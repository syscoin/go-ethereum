// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package core

import (
	"errors"
	"fmt"
	"math"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/misc/eip1559"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// SYSCOIN: A type-6 sender is a claim until the account authorizes both
// execution and payment. A failed prefix invalidates even factory creation.
// A failed paid call instead has a receipt and retains its gas and nonce.
var ErrFrameAuthorization = errors.New("invalid NEVM frame authorization")

type frameTransition struct {
	evm  *vm.EVM
	tx   *types.FrameTx
	hash common.Hash
	ctx  *vm.FrameContext
	logs func() []*types.Log
}

func applyNEVMFrame(evm *vm.EVM, tx *types.Transaction, gp *GasPool) (result *ExecutionResult, err error) {
	block := &evm.Context
	rules := evm.ChainConfig().Rules(block.BlockNumber, block.Random != nil, block.Time)
	if !rules.IsNEVMFrames || rules.IsAmsterdam {
		return nil, ErrTxTypeNotSupported
	}
	f := tx.FrameTx()
	intrinsic, floor, maximum, err := f.GasLimits()
	if err != nil {
		return nil, err
	}
	if f.ChainID.Cmp(evm.ChainConfig().ChainID) != 0 {
		return nil, types.ErrInvalidChainId
	}
	reserve, price, err := f.FeeBudget(block.BaseFee)
	if err != nil {
		return nil, err
	}
	db := evm.StateDB
	logView, ok := db.(interface{ CurrentTxLogs() []*types.Log })
	if !ok {
		return nil, errors.New("frame transaction requires a journaled log view")
	}
	if maximum > block.GasLimit {
		return nil, ErrGasLimitReached
	}
	if nonce := db.GetNonce(f.Sender); nonce != f.Nonce {
		if nonce < f.Nonce {
			return nil, ErrNonceTooHigh
		}
		return nil, ErrNonceTooLow
	}
	if err := gp.CheckGasLegacy(maximum); err != nil {
		return nil, err
	}
	db.Prepare(rules, f.Sender, block.Coinbase, nil, vm.ActivePrecompiles(rules), nil)
	db.AddAddressToAccessList(block.Coinbase)
	journal := db.Snapshot()
	defer func() {
		evm.SetFrameContext(nil)
		if err != nil {
			db.RevertToSnapshot(journal)
			_ = gp.ChargeGasLegacy(maximum, 0)
		}
	}()
	hash := tx.FrameSigningHash()
	ctx := vm.NewFrameContext(f, hash)
	evm.GasPrice = uint256.MustFromBig(price)
	evm.SetFrameContext(ctx)
	held := uint256.MustFromBig(reserve)
	ctx.OnPay = func(payer common.Address) error {
		// A prefix may have deployed the sender with CREATE2, advancing its
		// nonce once already. Always debit against the current journal.
		n := db.GetNonce(f.Sender)
		if n == math.MaxUint64 || db.GetBalance(payer).Lt(held) {
			return vm.ErrExecutionReverted
		}
		if db.Empty(f.Sender) {
			if ctx.StateGasLeft < vm.FrameNewAccountStateGas {
				return vm.ErrExecutionReverted
			}
			ctx.StateGasLeft -= vm.FrameNewAccountStateGas
		}
		db.SetNonce(f.Sender, n+1, tracing.NonceChangeEoACall)
		db.SubBalance(payer, held, tracing.BalanceDecreaseGasBuy)
		return nil
	}
	st := frameTransition{evm: evm, tx: f, hash: hash, ctx: ctx, logs: logView.CurrentTxLogs}
	outcomes, err := st.run()
	if err != nil {
		return nil, err
	}
	receipt := new(types.Receipt)
	if err := receipt.SetFrameResults(*ctx.Payer, outcomes); err != nil {
		return nil, err
	}
	if err := receipt.ValidateFrameResults(tx); err != nil {
		return nil, err
	}
	execution, stateGas := intrinsic, uint64(0)
	for _, out := range outcomes {
		execution += out.GasUsed.Execution
		stateGas += out.GasUsed.State
	}
	refund := min(db.GetRefund(), (execution+stateGas)/5)
	used := max(execution-min(refund, execution), floor) + stateGas
	paid, err := f.ChargedFee(used, block.BaseFee)
	if err != nil {
		return nil, err
	}
	receipt.FrameFeePaid = paid
	receipt.EffectiveGasPrice = price
	tip := new(big.Int).Sub(paid, new(big.Int).Mul(block.BaseFee, new(big.Int).SetUint64(used)))
	if paid.Cmp(reserve) < 0 {
		db.AddBalance(*ctx.Payer, new(uint256.Int).Sub(held, uint256.MustFromBig(paid)), tracing.BalanceIncreaseGasReturn)
	}
	if tip.Sign() != 0 {
		db.AddBalance(block.Coinbase, uint256.MustFromBig(tip), tracing.BalanceIncreaseRewardTransactionFee)
	}
	if err := gp.ChargeGasLegacy(maximum-used, used); err != nil {
		return nil, err
	}
	result = &ExecutionResult{UsedGas: used, MaxUsedGas: max(execution, floor) + stateGas, frameReceipt: receipt}
	if receipt.Status == types.ReceiptStatusFailed {
		result.Err = vm.ErrExecutionReverted
	}
	return result, nil
}

func (st *frameTransition) run() ([]types.FrameReceipt, error) {
	ctx, db := st.ctx, st.evm.StateDB
	out := make([]types.FrameReceipt, len(st.tx.Frames))
	var group struct {
		first, snapshot int
		auth            vm.FrameSnapshot
	}
	var skipping, joined bool
	for i, f := range st.tx.Frames {
		caller := ctx.Begin(i)
		target := st.tx.Sender
		if f.Target != nil {
			target = *f.Target
		}
		if ctx.Payer == nil {
			if f.Mode == types.FrameModeSender || (f.Mode == types.FrameModeDefault && f.Flags != 0) {
				return nil, ErrFrameAuthorization
			}
		} else if f.Mode != types.FrameModeSender && f.Mode != types.FrameModeDefault || f.Flags&(types.FrameApproveExecution|types.FrameApprovePayment) != 0 {
			return nil, ErrFrameAuthorization
		}
		joinsNext := f.Flags&types.FrameAtomicBatch != 0
		if skipping {
			ctx.Status[i].Status = uint8(types.FrameStatusSkipped)
			skipping = joinsNext
			continue
		}
		if !joined && joinsNext {
			group.first, group.snapshot, group.auth = i, db.Snapshot(), ctx.Snapshot()
			joined = true
		}
		start := len(st.logs())
		status := vm.FrameStatus{Status: 1, Execution: f.ExecutionGas}
		switch f.Mode {
		case types.FrameModeProof:
			if target != vm.SHRINCSProofAddress || !vm.VerifySHRINCSFrame(f.Data, st.hash, f.ExecutionGas) {
				return nil, fmt.Errorf("%w: proof %d", ErrFrameAuthorization, i)
			}
			digest := common.Hash(f.Data[32:64])
			if digest == (common.Hash{}) {
				digest = st.hash
			}
			ctx.Claims[vm.FrameClaim{Verifier: common.BytesToHash(target[:]), Key: common.Hash(f.Data[:32]), Message: digest}] = true
		default:
			// The signed bridge intent is a zero-value call to the identity
			// precompile. No precompile can authorize payment or execution.
			_, native := st.evm.FramePrecompile(target)
			identity := target == (common.Address{19: 4}) && f.Mode == types.FrameModeSender && f.Value.Sign() == 0 && len(f.Data) == 32
			if (native && !identity) || target == vm.SHRINCSProofAddress || (target.Cmp(common.Address{18: 0x81, 19: 0xa1}) >= 0 && target.Cmp(common.Address{18: 0x81, 19: 0xa3}) <= 0) {
				return nil, ErrFrameAuthorization
			}
			if f.Mode == types.FrameModeVerify && db.GetCodeSize(target) == 0 {
				return nil, ErrFrameAuthorization
			}
			left, callErr := st.call(caller, target, &f)
			status.Execution -= left
			if callErr != nil {
				if f.Mode == types.FrameModeVerify {
					return nil, fmt.Errorf("%w: verifier %d: %w", ErrFrameAuthorization, i, callErr)
				}
				status.Status = 0
				if joined {
					db.RevertToSnapshot(group.snapshot)
					ctx.Revert(group.auth)
					for j := group.first; j < i; j++ {
						ctx.Status[j].State = 0
						out[j].Logs = nil
					}
					joined = false
				}
				skipping = joinsNext
			} else {
				status.State = f.StateGas - ctx.StateGasLeft
				logs := st.logs()
				out[i].Logs = logs[start:len(logs):len(logs)]
				joined = joinsNext
			}
		}
		ctx.Status[i] = status
	}
	if !ctx.SenderApproved || ctx.Payer == nil {
		return nil, ErrFrameAuthorization
	}
	for i, status := range ctx.Status {
		out[i].Status = uint64(status.Status)
		out[i].GasUsed = types.FrameGasUsed{Execution: status.Execution, State: ctx.NetState(i)}
	}
	return out, nil
}

func (st *frameTransition) call(caller, target common.Address, f *types.Frame) (uint64, error) {
	db := st.evm.StateDB
	// Target warmth, like state credits, belongs to this frame even though
	// Geth normally takes its CALL snapshot after warming the destination.
	checkpoint, auth := db.Snapshot(), st.ctx.Snapshot()
	entry := uint64(100)
	if !db.AddressInAccessList(target) {
		entry = 3000
		db.AddAddressToAccessList(target)
	}
	var left vm.GasBudget
	var err error
	switch {
	case f.ExecutionGas < entry:
		err = vm.ErrOutOfGas
	case f.Mode == types.FrameModeVerify:
		_, left, err = st.evm.StaticCall(caller, target, f.Data, vm.NewGasBudget(f.ExecutionGas-entry, 0))
	default:
		var output []byte
		output, left, err = st.evm.Call(caller, target, f.Data, vm.NewGasBudget(f.ExecutionGas-entry, 0), uint256.MustFromBig(f.Value))
		// A successful EVM call can still fail the signed return condition.
		// Reuse the frame rollback boundary and retain actual execution gas.
		if err == nil && f.Flags&types.FrameRequireTrue != 0 &&
			(len(output) != common.HashLength || common.Hash(output) != (common.Hash{31: 1})) {
			err = vm.ErrExecutionReverted
		}
	}
	if err != nil {
		db.RevertToSnapshot(checkpoint)
		st.ctx.Revert(auth)
	}
	return left.ExecutionGas, err
}

// ValidateNEVMFrame runs candidate authorization on a private state copy.
// Pool policy admits self-paid transactions. Block import always checks the
// actual child header, nonce, payment and sender approval again.
func ValidateNEVMFrame(config *params.ChainConfig, parent *types.Header, statedb *state.StateDB, tx *types.Transaction) error {
	if tx.Type() != types.FrameTxType || parent == nil || parent.Number == nil || parent.GasLimit < 2 || config.IsLondon(parent.Number) && parent.BaseFee == nil {
		return ErrTxTypeNotSupported
	}
	height := new(big.Int).Add(parent.Number, big.NewInt(1))
	if !config.IsNEVMFrames(height) {
		return ErrTxTypeNotSupported
	}
	block := vm.BlockContext{
		CanTransfer: CanTransfer, Transfer: Transfer, BlockNumber: height, GasLimit: parent.GasLimit,
		Time: parent.Time + 1, Difficulty: new(big.Int), BaseFee: eip1559.CalcBaseFee(config, parent), Coinbase: parent.Coinbase,
		GetHash: func(n uint64) common.Hash {
			if n == parent.Number.Uint64() {
				return parent.Hash()
			}
			return common.Hash{}
		},
		ReadSYSHash: func(uint64) []byte { return nil }, GetNEVMAddress: func(common.Address) []byte { return nil },
		BTCCheckpointIndex: func(common.Hash) uint64 { return 0 }, BTCCheckpointLastIndex: func() uint64 { return 0 },
		BTCCheckpointHashByIndex: func(uint64) []byte { return nil }, ReadDataHash: func(common.Hash) []byte { return nil },
		ReadProofHash: func(common.Hash) []byte { return nil },
	}
	msg, err := TransactionToMessage(tx, types.MakeSigner(config, height, block.Time), block.BaseFee)
	if err != nil {
		return err
	}
	scratch := statedb.Copy()
	scratch.SetTxContext(tx.Hash(), 0, 1)
	evm := vm.NewEVM(block, scratch, config, vm.Config{})
	defer evm.Release()
	result, err := ApplyMessage(evm, msg, NewGasPool(block.GasLimit))
	if scratch.Error() != nil {
		return scratch.Error()
	}
	if err != nil {
		return err
	}
	if result.frameReceipt == nil || *result.frameReceipt.Payer != msg.From {
		return ErrFrameAuthorization
	}
	return nil
}
