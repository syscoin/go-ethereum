// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package core

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// SYSCOIN: a rejected prefix costs no gas, while a paid revert unwinds
// only its own group, preserving the nonce, payment and independent calls.
func TestNEVMFrameTransition(t *testing.T) {
	for _, test := range []string{"inactive", "wrong-chain", "unpaid", "bad-verifier", "atomic-revert", "independent-revert"} {
		t.Run(test, func(t *testing.T) {
			cfg := *params.SyscoinChainConfig
			height := new(big.Int).Add(cfg.VaultMigrationBlock, big.NewInt(10))
			cfg.NEVMFramesBlock = new(big.Int).Set(height)
			if test == "inactive" {
				cfg.NEVMFramesBlock.Add(height, big.NewInt(1))
			}
			db, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
			if err != nil {
				t.Fatal(err)
			}
			sender, logger, reject, miner := common.HexToAddress("0x1001"), common.HexToAddress("0x1002"), common.HexToAddress("0x1003"), common.HexToAddress("0x1004")
			const funds = 100_000_000
			db.SetBalance(sender, uint256.NewInt(funds), tracing.BalanceIncreaseGenesisBalance)
			code := "60035f5faa"
			if test == "bad-verifier" {
				code = "5f5ffd"
			}
			if test == "unpaid" {
				code = "60025f5faa"
			}
			for addr, body := range map[common.Address]string{sender: code, logger: "5f5fa000", reject: "5f5ffd"} {
				db.SetCode(addr, common.FromHex(body), tracing.CodeChangeGenesis)
			}
			bc := vm.BlockContext{CanTransfer: CanTransfer, Transfer: Transfer, BlockNumber: height, GasLimit: 3_000_000, BaseFee: big.NewInt(7), Coinbase: miner, Time: 1790000100, Difficulty: new(big.Int)}
			evm := vm.NewEVM(bc, db, &cfg, vm.Config{})
			defer evm.Release()
			first := types.FrameAtomicBatch
			if test == "independent-revert" {
				first = 0
			}
			inner := &types.FrameTx{ChainID: cfg.ChainID, Sender: sender, Tip: big.NewInt(2), MaxFee: big.NewInt(25_000_000),
				Frames: []types.Frame{
					{Mode: types.FrameModeDefault, Target: &logger, Value: new(big.Int), ExecutionGas: 25_000},
					{Mode: types.FrameModeVerify, Flags: 3, Value: new(big.Int), ExecutionGas: 25_000},
					{Mode: types.FrameModeSender, Flags: first, Target: &logger, Value: big.NewInt(6), ExecutionGas: 30_000},
					{Mode: types.FrameModeSender, Flags: types.FrameAtomicBatch, Target: &reject, Value: big.NewInt(7), ExecutionGas: 30_000},
					{Mode: types.FrameModeSender, Target: &logger, Value: big.NewInt(8), ExecutionGas: 30_000},
					{Mode: types.FrameModeSender, Target: &logger, Value: big.NewInt(9), ExecutionGas: 30_000},
				}}
			if test == "wrong-chain" {
				inner.ChainID = big.NewInt(5700)
			}
			tx := types.NewTx(inner)
			db.SetTxContext(tx.Hash(), 0, 1)
			evm.SetTxContext(vm.TxContext{Origin: sender})
			gp := NewGasPool(bc.GasLimit)
			result, err := applyNEVMFrame(evm, tx, gp)
			remaining := gp.Available(false)
			if test != "atomic-revert" && test != "independent-revert" {
				want := ErrFrameAuthorization
				if test == "inactive" {
					want = ErrTxTypeNotSupported
				}
				if test == "wrong-chain" {
					want = types.ErrInvalidChainId
				}
				if !errors.Is(err, want) || result != nil || remaining != bc.GasLimit || db.GetBalance(sender).Uint64() != funds || db.GetNonce(sender) != 0 || len(db.Logs()) != 0 {
					t.Fatalf("prefix: result=%v err=%v gas=%d logs=%d", result, err, remaining, len(db.Logs()))
				}
				return
			}
			if err != nil || !errors.Is(result.Err, vm.ErrExecutionReverted) {
				t.Fatalf("paid revert: %+v %v", result, err)
			}
			r := result.frameReceipt
			out := r.FrameReceipts
			// Each retained value transfer emits both the native and callee log.
			value, nlogs := uint64(9), 3
			if first == 0 {
				value += 6
				nlogs += 2
			}
			if len(out) != 6 || out[3].Status != 0 || out[4].Status != types.FrameStatusSkipped || out[5].Status != 1 || len(r.Logs) != nlogs || len(db.Logs()) != nlogs || db.GetBalance(logger).Uint64() != value || !db.GetBalance(reject).IsZero() {
				t.Fatalf("frame effects: %+v value=%d", out, db.GetBalance(logger).Uint64())
			}
			gas := result.UsedGas
			if gas == 0 || gp.CumulativeUsed() != gas || remaining != bc.GasLimit-gas || db.GetNonce(sender) != 1 || r.FrameFeePaid.Uint64() != gas*9 || db.GetBalance(sender).Uint64() != funds-value-gas*9 || db.GetBalance(miner).Uint64() != gas*2 {
				t.Fatalf("used=%d remaining=%d fee=%v", gas, remaining, r.FrameFeePaid)
			}
		})
	}
}
