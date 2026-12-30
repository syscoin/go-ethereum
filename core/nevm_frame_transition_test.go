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

// A tiny fixture distinguishes an empty VERIFY from the following nonempty
// self-call. It stores a rotation marker outside the application group.
// Every external callee allocates a slot and emits a log before returning.
func TestNEVMFrameRequireTrue(t *testing.T) {
	const (
		okWord    = "60015f5260205ff3"
		falseWord = "60205ff3"
		funds     = 100_000_000
		slotCost  = 64 * 1530
	)
	sender, prior, target, next, tail, miner := common.Address{1}, common.Address{2}, common.Address{3}, common.Address{4}, common.Address{5}, common.Address{6}
	for _, tc := range []struct {
		name, suffix            string
		legacy, atomic, success bool
	}{
		{"true", okWord, false, false, true},
		{"false", falseWord, false, false, false},
		{"empty", "00", false, false, false},
		{"short", "60015f5360015ff3", false, false, false},
		{"long", "60015f5260215ff3", false, false, false},
		{"noncanonical", "60025f5260205ff3", false, false, false},
		{"high-bits", "60015f5260015f5360205ff3", false, false, false},
		{"revert-with-true", "60015f5260205ffd", false, false, false},
		{"exception", "fe", false, false, false},
		{"legacy-false", falseWord, true, false, true},
		{"legacy-empty", "00", true, false, true},
		{"atomic-false", falseWord, false, true, false},
		{"atomic-true", okWord, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := *params.SyscoinChainConfig
			cfg.NEVMFramesBlock = new(big.Int).Add(cfg.VaultMigrationBlock, big.NewInt(10))
			db, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
			if err != nil {
				t.Fatal(err)
			}
			db.SetBalance(sender, uint256.NewInt(funds), tracing.BalanceIncreaseGenesisBalance)
			db.SetCode(sender, common.FromHex("3660095760035f5faa5b60015f5500"), tracing.CodeChangeGenesis)
			for addr, suffix := range map[common.Address]string{prior: okWord, target: tc.suffix, next: okWord, tail: okWord} {
				db.SetCode(addr, common.FromHex("60015f555f5fa0"+suffix), tracing.CodeChangeGenesis)
			}
			bc := vm.BlockContext{CanTransfer: CanTransfer, Transfer: Transfer, BlockNumber: cfg.NEVMFramesBlock, GasLimit: 3_000_000, BaseFee: big.NewInt(7), Coinbase: miner, Time: 1790000100, Difficulty: new(big.Int)}
			evm := vm.NewEVM(bc, db, &cfg, vm.Config{})
			defer evm.Release()
			f := &types.FrameTx{ChainID: cfg.ChainID, Sender: sender, Tip: big.NewInt(2), MaxFee: big.NewInt(25_000_000),
				Frames: []types.Frame{
					{Mode: types.FrameModeVerify, Flags: 3, ExecutionGas: 25000},
					{Mode: types.FrameModeSender, Data: []byte{1}, ExecutionGas: 64000, StateGas: 100000},
				}}
			app := func(to common.Address, flags uint8) {
				f.Frames = append(f.Frames, types.Frame{Mode: types.FrameModeSender, Flags: flags, Target: &to, Value: big.NewInt(7), Data: []byte{0xde, 0xad}, ExecutionGas: 60000, StateGas: 100000})
			}
			checked := types.FrameRequireTrue
			if tc.legacy {
				checked = 0
			}
			if tc.atomic {
				app(prior, checked|types.FrameAtomicBatch)
				checked |= types.FrameAtomicBatch
			}
			index := len(f.Frames)
			app(target, checked)
			if tc.atomic {
				app(next, types.FrameRequireTrue)
			}
			app(tail, 0)
			tx := types.NewTx(f)
			db.SetTxContext(tx.Hash(), 0, 1)
			evm.SetTxContext(vm.TxContext{Origin: sender})
			gp := NewGasPool(bc.GasLimit)
			result, err := applyNEVMFrame(evm, tx, gp)
			if err != nil {
				t.Fatal(err)
			}
			r := result.frameReceipt
			if err := r.ValidateFrameResults(tx); err != nil {
				t.Fatal(err)
			}
			out := r.FrameReceipts
			if (r.Status == 1) != tc.success || (out[index].Status == 1) != tc.success || (result.Err == nil) != tc.success {
				t.Fatalf("wrong status %d, result %v, frames %+v", r.Status, result.Err, out)
			}
			if out[index].GasUsed.Execution == 0 || (tc.suffix == falseWord && out[index].GasUsed.Execution >= 60000) {
				t.Fatalf("incorrect execution charge %+v", out[index].GasUsed)
			}
			if db.GetNonce(sender) != 1 || db.GetState(sender, common.Hash{}) != (common.Hash{31: 1}) || out[1].GasUsed.State != slotCost {
				t.Fatal("nonce or independent rotation lost")
			}
			if tc.atomic && !tc.success && (out[index-1].Status != 1 || out[index-1].GasUsed.Execution == 0 ||
				out[index+1].Status != types.FrameStatusSkipped || out[index+1].GasUsed != (types.FrameGasUsed{})) {
				t.Fatalf("incorrect group outcomes %+v", out)
			}
			var value uint64
			for i, frame := range f.Frames[2:] {
				addr := *frame.Target
				receipt := out[i+2]
				if tc.success || addr == tail {
					if db.GetBalance(addr).Uint64() != 7 || db.GetState(addr, common.Hash{}) != (common.Hash{31: 1}) ||
						receipt.Status != 1 || len(receipt.Logs) != 2 || receipt.GasUsed.State != slotCost {
						t.Fatalf("missing committed effects for %s, %+v", addr, receipt)
					}
					value += 7
				} else if !db.GetBalance(addr).IsZero() || db.GetState(addr, common.Hash{}) != (common.Hash{}) ||
					len(receipt.Logs) != 0 || receipt.GasUsed.State != 0 {
					t.Fatalf("effects survived failure at %s, %+v", addr, receipt)
				}
			}
			intrinsic, floor, _, err := tx.FrameTx().GasLimits()
			if err != nil {
				t.Fatal(err)
			}
			execution, stateGas := intrinsic, uint64(0)
			for _, o := range out {
				execution += o.GasUsed.Execution
				stateGas += o.GasUsed.State
			}
			used := max(execution, floor) + stateGas
			if len(db.Logs()) != int(value/7)*2 || len(db.Logs()) != len(r.Logs) || used != result.UsedGas ||
				gp.CumulativeUsed() != used || r.FrameFeePaid.Uint64() != used*9 ||
				db.GetBalance(sender).Uint64() != funds-value-used*9 || db.GetBalance(miner).Uint64() != used*2 {
				t.Fatalf("incorrect settlement gas=%d used=%d fee=%v logs=%d", used, result.UsedGas, r.FrameFeePaid, len(db.Logs()))
			}
			wire, err := r.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			var decoded types.Receipt
			if err = decoded.UnmarshalBinary(wire); err != nil {
				t.Fatal(err)
			}
			if err = decoded.ValidateFrameResults(tx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
