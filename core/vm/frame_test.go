// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Cover Frame-only instructions, isolation and nested rollback.
package vm

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

func newFrameVM(t *testing.T) (*EVM, *FrameContext, *state.StateDB) {
	t.Helper()
	db, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatal(err)
	}
	block := BlockContext{
		BlockNumber: big.NewInt(1),
		CanTransfer: func(db StateDB, from common.Address, amount *uint256.Int) bool {
			return db.GetBalance(from).Cmp(amount) >= 0
		},
		Transfer: func(db StateDB, from, to common.Address, amount *uint256.Int, _ *params.Rules) {
			db.SubBalance(from, amount, tracing.BalanceChangeTransfer)
			db.AddBalance(to, amount, tracing.BalanceChangeTransfer)
		},
	}
	cfg := *params.SyscoinChainConfig
	cfg.RolluxBlock, cfg.ShanghaiBlock, cfg.NexusBlock = new(big.Int), new(big.Int), new(big.Int)
	cfg.LibertyBlock, cfg.NEVMFramesBlock = new(big.Int), big.NewInt(1)
	evm := NewEVM(block, db, &cfg, Config{})
	t.Cleanup(evm.Release)
	if !evm.chainRules.IsNEVMFrames {
		t.Fatal("missing test activation")
	}
	target := common.HexToAddress("0x2000")
	tx := &types.FrameTx{
		Nonce: 42, Sender: common.HexToAddress("0x1000"), Tip: big.NewInt(3), MaxFee: big.NewInt(10000000),
		Frames: []types.Frame{
			{Mode: types.FrameModeProof, Target: &target, Value: new(big.Int), Data: []byte{5, 6}},
			{Mode: types.FrameModeVerify, Flags: 3, ExecutionGas: 100000, StateGas: 400000, Value: new(big.Int)},
			{Mode: types.FrameModeSender, Flags: 4, ExecutionGas: 12345, StateGas: 654321, Value: big.NewInt(33), Data: []byte{0x11, 0x22, 0x33}},
			{Mode: types.FrameModeDefault, Value: new(big.Int)},
		},
	}
	c := NewFrameContext(tx, common.HexToHash("0xabcd"))
	evm.SetFrameContext(c)
	c.Begin(1)
	return evm, c, db
}

func runFrameCode(evm *EVM, c *FrameContext, code string) ([]byte, uint64, error) {
	evm.StateDB.SetCode(c.tx.Sender, common.FromHex(code), tracing.CodeChangeGenesis)
	out, gas, err := evm.Call(c.origin, c.tx.Sender, nil, NewGasBudget(1_000_000, 0), new(uint256.Int))
	return out, gas.ExecutionGas, err
}

func checkFrameWord(t *testing.T, evm *EVM, c *FrameContext, code string, want uint64) {
	t.Helper()
	out, _, err := runFrameCode(evm, c, code+"5f5260205ff3")
	if err != nil || len(out) != 32 || !bytes.Equal(out, common.LeftPadBytes(uint256.NewInt(want).Bytes(), 32)) {
		t.Fatalf("%s => %x, %v, want %#x", code, out, err, want)
	}
}

func checkFrameInvalid(t *testing.T, evm *EVM, c *FrameContext, code string) {
	t.Helper()
	_, left, err := runFrameCode(evm, c, code)
	var invalid *ErrInvalidOpCode
	if !errors.As(err, &invalid) || left != 0 {
		t.Fatalf("%s => gas %d err %v", code, left, err)
	}
}

func TestNEVMFrameGating(t *testing.T) {
	evm, c, _ := newFrameVM(t)
	checkFrameWord(t, evm, c, "5fb0", 6)
	evm.SetTxContext(TxContext{})
	for _, op := range []OpCode{APPROVE, TXPARAM, FRAMEDATALOAD, FRAMEDATACOPY, FRAMEPARAM, HASCLAIM} {
		if StringToOp(op.String()) != op {
			t.Fatal(op)
		}
		checkFrameInvalid(t, evm, c, fmt.Sprintf("5f5f5f5f%02x", byte(op)))
	}
	evm.chainRules.IsNEVMFrames = false
	evm.SetFrameContext(c)
	checkFrameInvalid(t, evm, c, "5fb0")
	if _, ok := evm.FramePrecompile(common.Address{19: 4}); ok {
		t.Fatal("inactive precompile lookup")
	}
}

func TestNEVMFrameRequireTrueIntrospection(t *testing.T) {
	evm, c, _ := newFrameVM(t)
	c.tx.Frames[2].Target = &common.Address{1}
	// FRAMEPARAM exposes the signed bit only in the full flags word.
	for _, atomic := range []uint8{0, types.FrameAtomicBatch} {
		flags := types.FrameRequireTrue | atomic
		c.tx.Frames[2].Flags = flags
		checkFrameWord(t, evm, c, "60036002b3", uint64(flags))
		checkFrameWord(t, evm, c, "60066002b3", 0)
		checkFrameWord(t, evm, c, "60076002b3", uint64(atomic>>2))
	}
}

func TestNEVMFrameIntrospection(t *testing.T) {
	evm, c, _ := newFrameVM(t)
	for param, want := range map[int]uint64{0: 6, 1: 42, 2: 0x1000, 3: 3, 4: 10000000, 7: 0, 8: 0xabcd, 9: 4, 10: 1, 11: 400000} {
		checkFrameWord(t, evm, c, fmt.Sprintf("60%02xb0", param), want)
	}
	for param, want := range map[int]uint64{0: 0x1000, 1: 12345, 2: 2, 3: 4, 4: 3, 6: 0, 7: 1, 8: 33, 9: 654321} {
		checkFrameWord(t, evm, c, fmt.Sprintf("60%02x6002b3", param), want)
	}
	c.Status[0] = FrameStatus{1, 23, 45}
	for param, want := range map[int]uint64{0: 0x2000, 4: 2, 5: 1, 10: 23, 11: 45} {
		checkFrameWord(t, evm, c, fmt.Sprintf("60%02x5fb3", param), want)
	}
	for _, code := range []string{"6005b0", "6006b0", "600cb0", "60056001b3", "600a6002b3", "600b6001b3", "5f6004b3", "5f5fb1", "5f5f5f5fb2", "5f195fb1", "5f19b0", "5f5f19b3"} {
		checkFrameInvalid(t, evm, c, code)
	}
	checkFrameWord(t, evm, c, "60026001b160f01c", 0x2233)
	checkFrameWord(t, evm, c, "60025f19b1", 0)
	out, _, err := runFrameCode(evm, c, "6002600460015fb260045ff3")
	if err != nil || !bytes.Equal(out, []byte{0x22, 0x33, 0, 0}) {
		t.Fatalf("copy %x %v", out, err)
	}
	checkFrameWord(t, evm, c, "32", 0xaa)
	checkFrameWord(t, evm, c, "33", 0xaa)
	c.Begin(2)
	checkFrameWord(t, evm, c, "32", 0x1000)
	checkFrameWord(t, evm, c, "33", 0x1000)
	c.Begin(3)
	checkFrameWord(t, evm, c, "32", 0xaa)
}

func TestNEVMFrameClaimsAndProof(t *testing.T) {
	evm, c, _ := newFrameVM(t)
	claim := FrameClaim{common.Hash{0: 1, 31: 2}, common.Hash{31: 3}, common.Hash{31: 4}}
	c.Claims[claim] = true
	checkFrameWord(t, evm, c, fmt.Sprintf("600460037f%xb4", claim.Verifier[:]), 1)
	checkFrameWord(t, evm, c, "600460036002b4", 0)
	checkFrameWord(t, evm, c, fmt.Sprintf("600460027f%xb4", claim.Verifier[:]), 0)
	checkFrameWord(t, evm, c, fmt.Sprintf("600560037f%xb4", claim.Verifier[:]), 0)
	c.Begin(0)
	for _, code := range []string{"5fb0", "32", "33", "5f54", "5f5c", "5f5f5f5f6101025afa", "5f5f5f5f6110005afa", "5f5f5f5f5f5afa"} {
		checkFrameInvalid(t, evm, c, code)
	}
	checkFrameWord(t, evm, c, "6001600201", 3)
	checkFrameWord(t, evm, c, "5f5f5f5f60045afa", 1)
	if _, ok := evm.FramePrecompile(common.Address{19: 4}); !ok {
		t.Fatal("missing identity")
	}
}

func TestNEVMFrameApproval(t *testing.T) {
	evm, c, db := newFrameVM(t)
	sender := c.tx.Sender
	for _, code := range []string{"5f5f5faa", "60015f5faa", "60045f5faa", "6101035f5faa", "60035f5faa"} {
		if out, left, err := runFrameCode(evm, c, code); !errors.Is(err, ErrExecutionReverted) || len(out) != 0 || left == 0 {
			t.Fatalf("invalid scope %s => %x %d %v", code, out, left, err)
		}
	}
	if _, _, err := runFrameCode(evm, c, "60015f55"); !errors.Is(err, ErrWriteProtection) {
		t.Fatalf("verify sstore: %v", err)
	}
	calls := 0
	c.OnPay = func(payer common.Address) error {
		calls++
		db.SetNonce(sender, 43, tracing.NonceChangeEoACall)
		c.StateGasLeft -= 123
		return ErrExecutionReverted
	}
	if _, _, err := runFrameCode(evm, c, "60035f5faa"); !errors.Is(err, ErrExecutionReverted) || calls != 1 || c.SenderApproved || c.Payer != nil || db.GetNonce(sender) != 0 || c.StateGasLeft != 400000 {
		t.Fatal("payment rollback", err)
	}
	c.OnPay = func(payer common.Address) error { calls++; return nil }
	db.SetCode(sender, common.FromHex("602a5f52600360205faa00"), tracing.CodeChangeGenesis)
	out, _, err := evm.StaticCall(c.origin, sender, nil, NewGasBudget(100000, 0))
	if err != nil || !c.SenderApproved || c.Payer == nil || *c.Payer != sender || calls != 2 || len(out) != 32 || out[31] != 42 {
		t.Fatal("combined approval", out, err)
	}
	if _, _, err := runFrameCode(evm, c, "60035f5faa"); !errors.Is(err, ErrExecutionReverted) || calls != 2 {
		t.Fatal("repeat approval", err)
	}
}

func TestNEVMFrameApprovalRollback(t *testing.T) {
	evm, c, db := newFrameVM(t)
	sender := c.tx.Sender
	payer := common.HexToAddress("0x2000")
	c.OnPay = func(address common.Address) error {
		db.SetNonce(sender, 43, tracing.NonceChangeEoACall)
		c.StateGasLeft -= 123
		return nil
	}
	// The designated account may implement APPROVE in a library. A parent
	// revert must roll back both state and approval despite child success.
	db.SetCode(payer, common.FromHex("60035f5faa"), tracing.CodeChangeGenesis)
	if _, _, err := evm.StaticCall(c.origin, payer, nil, NewGasBudget(100000, 0)); !errors.Is(err, ErrExecutionReverted) {
		t.Fatal("approval by wrong contract", err)
	}
	delegate := "5f5f5f5f6120005af4"
	if _, _, err := runFrameCode(evm, c, delegate+"5f5ffd"); !errors.Is(err, ErrExecutionReverted) || c.SenderApproved || c.Payer != nil || db.GetNonce(sender) != 0 || c.StateGasLeft != 400000 {
		t.Fatal("child approval survived revert", err)
	}
	checkFrameWord(t, evm, c, delegate, 1)
	if !c.SenderApproved || c.Payer == nil || *c.Payer != sender || db.GetNonce(sender) != 43 || c.StateGasLeft != 399877 {
		t.Fatal("missing child approval")
	}

	evm, c, db = newFrameVM(t)
	c.OnPay = func(address common.Address) error { return nil }
	c.tx.Frames[1].Flags = types.FrameApproveExecution
	if _, _, err := runFrameCode(evm, c, "60035f5faa"); !errors.Is(err, ErrExecutionReverted) {
		t.Fatal("scope beyond flags", err)
	}
	if _, _, err := runFrameCode(evm, c, "60025f5faa"); err != nil || !c.SenderApproved || c.Payer != nil {
		t.Fatal("execution scope", err)
	}
	c.tx.Frames[2] = types.Frame{Mode: types.FrameModeVerify, Target: &payer, Flags: types.FrameApprovePayment}
	c.Begin(2)
	db.SetCode(payer, common.FromHex("60015f5faa"), tracing.CodeChangeGenesis)
	if _, _, err := evm.StaticCall(c.origin, payer, nil, NewGasBudget(100000, 0)); err != nil || c.Payer == nil || *c.Payer != payer {
		t.Fatal("payment scope", err)
	}
}

func TestNEVMFrameSlotOwnership(t *testing.T) {
	evm, c, db := newFrameVM(t)
	c.Begin(2)
	c.StateGasLeft = frameSlotStateGas - 1
	if _, left, err := runFrameCode(evm, c, "60015f55"); !errors.Is(err, ErrOutOfGas) || left != 0 || len(c.owners) != 0 || c.StateGasLeft != frameSlotStateGas-1 {
		t.Fatal("state limit", err, left)
	}
	c.StateGasLeft = frameSlotStateGas
	if _, left, err := runFrameCode(evm, c, "60015f55"); err != nil || left != 1000000-12105 || c.StateGasLeft != 0 {
		t.Fatal("cold allocate", err, left)
	}
	if _, left, err := runFrameCode(evm, c, "5f5f55"); err != nil || left != 1000000-104 || c.StateGasLeft != frameSlotStateGas || db.GetRefund() != 10000 {
		t.Fatal("same frame credit", err, left, db.GetRefund())
	}
	if _, left, err := runFrameCode(evm, c, "60015f55"); err != nil || left != 1000000-10105 || c.StateGasLeft != 0 {
		t.Fatal("warm allocate", err, left)
	}
	c.Status[2] = FrameStatus{1, 222, frameSlotStateGas}
	c.Begin(3)
	if _, _, err := runFrameCode(evm, c, "5f5f555f5ffd"); !errors.Is(err, ErrExecutionReverted) || c.NetState(2) != frameSlotStateGas || c.StateGasLeft != 0 || db.GetRefund() != 10000 {
		t.Fatal("release rollback", err)
	}
	checkFrameWord(t, evm, c, "600b6002b3", frameSlotStateGas)
	group, checkpoint := c.Snapshot(), db.Snapshot()
	checkFrameWord(t, evm, c, "5f5f55600b6002b3", 0)
	if c.NetState(2) != 0 || c.StateGasLeft != 0 {
		t.Fatal("credit belonged to earlier frame")
	}
	db.RevertToSnapshot(checkpoint)
	c.Revert(group)
	if c.NetState(2) != frameSlotStateGas || len(c.owners) != 1 {
		t.Fatal("atomic release rollback")
	}
}

func TestNEVMFrameTransient(t *testing.T) {
	evm, c, _ := newFrameVM(t)
	c.Begin(2)
	checkFrameWord(t, evm, c, "602a5f5d5f5c", 42)
	if _, _, err := runFrameCode(evm, c, "60015f5d5f5ffd"); !errors.Is(err, ErrExecutionReverted) {
		t.Fatal(err)
	}
	checkFrameWord(t, evm, c, "5f5c", 42)
	c.Begin(3)
	checkFrameWord(t, evm, c, "5f5c", 0)
}

func TestNEVMFrameValueAndCreation(t *testing.T) {
	evm, c, db := newFrameVM(t)
	from, to := c.tx.Sender, common.HexToAddress("0x2000")
	db.SetBalance(from, uint256.NewInt(100), tracing.BalanceChangeUnspecified)
	c.Begin(2)
	c.StateGasLeft = FrameNewAccountStateGas - 1
	if _, _, err := evm.Call(from, to, nil, NewGasBudget(100000, 0), uint256.NewInt(1)); !errors.Is(err, ErrOutOfGas) || db.Exist(to) || len(db.CurrentTxLogs()) != 0 {
		t.Fatal("failed transfer", err)
	}
	c.StateGasLeft = FrameNewAccountStateGas
	if _, _, err := evm.Call(from, to, nil, NewGasBudget(100000, 0), uint256.NewInt(1)); err != nil || db.GetBalance(to).Uint64() != 1 || c.StateGasLeft != 0 {
		t.Fatal("native transfer", err)
	}
	logs := db.CurrentTxLogs()
	if len(logs) != 1 || logs[0].Address != common.HexToAddress("0xfffffffffffffffffffffffffffffffffffffffe") || len(logs[0].Topics) != 3 || logs[0].Topics[0] != common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef") || logs[0].Topics[1] != common.BytesToHash(from[:]) || logs[0].Topics[2] != common.BytesToHash(to[:]) || len(logs[0].Data) != 32 || logs[0].Data[31] != 1 {
		t.Fatal("native log", logs)
	}
	db.SetCode(to, common.FromHex("5f5ffd"), tracing.CodeChangeGenesis)
	if _, _, err := evm.Call(from, to, nil, NewGasBudget(100000, 0), uint256.NewInt(2)); !errors.Is(err, ErrExecutionReverted) || db.GetBalance(to).Uint64() != 1 || len(db.CurrentTxLogs()) != 1 {
		t.Fatal("log rollback", err)
	}
	init := common.FromHex("60015ff3")
	c.StateGasLeft = FrameNewAccountStateGas + 1529
	if _, address, _, err := evm.Create(from, init, NewGasBudget(100000, 0), new(uint256.Int)); !errors.Is(err, ErrCodeStoreOutOfGas) || db.Exist(address) || c.StateGasLeft != FrameNewAccountStateGas+1529 {
		t.Fatal("runtime deposit rollback", err)
	}
	c.StateGasLeft = FrameNewAccountStateGas + 1530
	if _, address, left, err := evm.Create(from, init, NewGasBudget(100000, 0), new(uint256.Int)); err != nil || left.ExecutionGas != 100000-14 || len(db.GetCode(address)) != 1 || c.StateGasLeft != 0 {
		t.Fatal("runtime deposit", err, left)
	}
}

func TestNEVMFrameRefunds(t *testing.T) {
	evm, c, db := newFrameVM(t)
	c.Begin(2)
	db.SetCode(c.tx.Sender, []byte{0x00}, tracing.CodeChangeGenesis)
	db.SetState(c.tx.Sender, common.Hash{}, common.Hash{31: 1})
	db.Finalise(evm.chainRules)
	c.StateGasLeft = 0
	if _, left, err := runFrameCode(evm, c, "5f5f55"); err != nil || left != 1_000_000-12104 || db.GetRefund() != 11616 || c.StateGasLeft != 0 {
		t.Fatal("clear original", err, left, db.GetRefund())
	}
	if _, left, err := runFrameCode(evm, c, "60015f55"); err != nil || left != 1_000_000-105 || db.GetRefund() != 10000 || c.StateGasLeft != 0 {
		t.Fatal("reset original", err, left, db.GetRefund())
	}
}

func TestNEVMFrameChildTransfer(t *testing.T) {
	evm, c, db := newFrameVM(t)
	from, to := c.tx.Sender, common.HexToAddress("0x2000")
	db.SetBalance(from, uint256.NewInt(100), tracing.BalanceChangeUnspecified)
	c.Begin(2)
	c.StateGasLeft = FrameNewAccountStateGas - 1
	// Four zero-length memory operands, 1 wei, new recipient and zero gas.
	send := "5f5f5f5f60016120005ff1"
	checkFrameWord(t, evm, c, send, 0)
	if db.Exist(to) || len(db.CurrentTxLogs()) != 0 || db.GetBalance(from).Uint64() != 100 {
		t.Fatal("child with no state budget")
	}
	c.StateGasLeft = FrameNewAccountStateGas
	if _, _, err := runFrameCode(evm, c, send+"5f5ffd"); !errors.Is(err, ErrExecutionReverted) || db.Exist(to) || c.StateGasLeft != FrameNewAccountStateGas || len(db.CurrentTxLogs()) != 0 {
		t.Fatal("parent rollback", err)
	}
	checkFrameWord(t, evm, c, send, 1)
	if len(db.CurrentTxLogs()) != 1 || c.StateGasLeft != 0 || db.GetBalance(to).Uint64() != 1 {
		t.Fatal("funded child")
	}
	checkFrameWord(t, evm, c, send, 1)
	if len(db.CurrentTxLogs()) != 2 || c.StateGasLeft != 0 || db.GetBalance(to).Uint64() != 2 {
		t.Fatal("existing account")
	}
}

func TestNEVMFrameSelfdestruct(t *testing.T) {
	evm, c, db := newFrameVM(t)
	from, to := c.tx.Sender, common.HexToAddress("0x2000")
	db.SetBalance(from, uint256.NewInt(73), tracing.BalanceChangeUnspecified)
	c.Begin(2)
	c.StateGasLeft = FrameNewAccountStateGas - 1
	if _, _, err := runFrameCode(evm, c, "612000ff"); !errors.Is(err, ErrOutOfGas) || db.Exist(to) || len(db.CurrentTxLogs()) != 0 || db.GetBalance(from).Uint64() != 73 {
		t.Fatal("beneficiary limit", err)
	}
	c.StateGasLeft = FrameNewAccountStateGas
	if _, left, err := runFrameCode(evm, c, "612000ff"); err != nil || left != 1_000_000-17003 || db.GetBalance(to).Uint64() != 73 || len(db.CurrentTxLogs()) != 1 || c.StateGasLeft != 0 {
		t.Fatal("beneficiary success", err, left)
	}
}
