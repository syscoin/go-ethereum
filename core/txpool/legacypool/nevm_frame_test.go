// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package legacypool

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// SYSCOIN: the synthetic sender is a contract that explicitly APPROVEs
// execution and payment. Replacing its code must retire pending authorizations.
func framePoolFixture(t *testing.T, activation *big.Int) (*LegacyPool, *types.Header, *types.FrameTx) {
	t.Helper()
	cfg := *params.SyscoinChainConfig
	cfg.NEVMFramesBlock = activation
	head := &types.Header{Number: big.NewInt(999999), Difficulty: new(big.Int), BaseFee: big.NewInt(1000), GasLimit: 30000000, GasUsed: 15000000}
	db, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatal(err)
	}
	sender := common.HexToAddress("0xfe0001")
	db.SetNonce(sender, 1, tracing.NonceChangeGenesis)
	db.SetCode(sender, common.FromHex("60035f5faa"), tracing.CodeChangeGenesis)
	db.SetBalance(sender, uint256.NewInt(1e12), tracing.BalanceIncreaseGenesisBalance)
	pool := New(testTxPoolConfig, newTestBlockChain(&cfg, head.GasLimit, db, nil))
	if err := pool.Init(1, head, txpool.NewReservationTracker().NewHandle(1)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	frame := &types.FrameTx{Sender: sender, ChainID: cfg.ChainID, Nonce: 1, MaxFee: big.NewInt(1000000000), Tip: big.NewInt(5),
		Frames: []types.Frame{{Mode: types.FrameModeVerify, Flags: types.FrameApproveExecution | types.FrameApprovePayment, ExecutionGas: 50000}}}
	return pool, head, frame
}

func TestNEVMFramePoolActivation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		block *big.Int
	}{{"disabled", nil}, {"future", big.NewInt(1000001)}} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, f := framePoolFixture(t, tc.block)
			tx := types.NewTx(f)
			if tc.block == nil && p.Filter(tx) {
				t.Fatal("default-off pool routed a Frame")
			}
			if err := p.addRemoteSync(tx); !errors.Is(err, core.ErrTxTypeNotSupported) {
				t.Fatal(err)
			}
		})
	}
	p, h, f := framePoolFixture(t, big.NewInt(1000000))
	tx := types.NewTx(f)
	if !p.Filter(tx) {
		t.Fatal("no accepted pool")
	}
	if err := p.addRemoteSync(tx); err != nil {
		t.Fatal(err)
	}
	if !p.Has(tx.Hash()) || p.Nonce(f.Sender) != 2 || p.currentState.GetNonce(f.Sender) != 1 || p.currentState.GetBalance(f.Sender).Uint64() != 1e12 {
		t.Fatal("approval preflight changed parent state or failed promotion")
	}
	onlyPlain := txpool.PendingFilter{BaseFee: uint256.NewInt(1000), MinTip: uint256.NewInt(5)}
	pending, count := p.Pending(onlyPlain)
	txs := pending[f.Sender]
	if count != 1 || len(txs) != 1 || txs[0].Resolve().Hash() != tx.Hash() || txs[0].Gas != tx.Gas() || txs[0].BlobGas != 0 {
		t.Fatal("absent or malformed pending Frame")
	}
	if blobs, n := p.Pending(txpool.PendingFilter{BlobTxs: true}); len(blobs) != 0 || n != 0 {
		t.Fatal("Frame routed as blob")
	}
	if err := p.addRemoteSync(tx); !errors.Is(err, txpool.ErrAlreadyKnown) {
		t.Fatal(err)
	}
	h2 := types.CopyHeader(h)
	h2.ParentHash, h2.Number = h.Hash(), new(big.Int).Add(h.Number, common.Big1)
	p.Reset(h, h2)
	if !p.Has(tx.Hash()) {
		t.Fatal("unchanged approval dropped")
	}
	p.mu.Lock()
	p.currentState.SetCode(f.Sender, []byte{0}, tracing.CodeChangeUnspecified)
	p.mu.Unlock()
	h3 := types.CopyHeader(h2)
	h3.ParentHash, h3.Number = h2.Hash(), new(big.Int).Add(h2.Number, common.Big1)
	p.Reset(h2, h3)
	if p.Has(tx.Hash()) || p.Nonce(f.Sender) != 1 {
		t.Fatal("stale approval retained after reset")
	}
	if err := p.addRemoteSync(tx); err == nil {
		t.Fatal("claimed sender accepted without approval")
	}
	if pending, queued := p.Stats(); pending != 0 || queued != 0 {
		t.Fatal("invalid transaction retained")
	}
}

func TestNEVMFramePoolChecks(t *testing.T) {
	p, h, f := framePoolFixture(t, big.NewInt(1000000))
	for _, tc := range []struct {
		name string
		edit func(*types.FrameTx)
		want error
	}{
		{"wrong chain", func(x *types.FrameTx) { x.ChainID = big.NewInt(5700) }, txpool.ErrInvalidSender},
		{"stale nonce", func(x *types.FrameTx) { x.Nonce = 0 }, core.ErrNonceTooLow},
		{"future nonce", func(x *types.FrameTx) { x.Nonce = 2 }, core.ErrNonceTooHigh},
		{"must reserve full cap", func(x *types.FrameTx) { x.MaxFee = big.NewInt(1000000000001) }, core.ErrInsufficientFunds},
		{"block gas", func(x *types.FrameTx) { x.Frames[0].StateGas = h.GasLimit }, txpool.ErrGasLimit},
		{"base fee", func(x *types.FrameTx) { x.MaxFee = big.NewInt(1) }, types.ErrGasFeeCapTooLow},
		{"low tip", func(x *types.FrameTx) { x.Tip = new(big.Int) }, txpool.ErrTxGasPriceTooLow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := types.NewTx(f).FrameTx()
			tc.edit(x)
			if err := p.addRemoteSync(types.NewTx(x)); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	// A zero-data VERIFY with 5000 execution fits below the creation intrinsic
	// and below the ordinary transaction threshold.
	f.Frames[0].ExecutionGas = 5000
	f.Tip = big.NewInt(5000)
	gas := int64(types.NewTx(f).Gas())
	if gas >= int64(params.TxGas) {
		t.Fatal("expected below EOA intrinsic")
	}
	f.MaxFee = big.NewInt(gas*1001 - 1)
	if err := p.addRemoteSync(types.NewTx(f)); !errors.Is(err, txpool.ErrTxGasPriceTooLow) {
		t.Fatal(err)
	}
	f.MaxFee.Add(f.MaxFee, common.Big1)
	tx := types.NewTx(f)
	if err := p.addRemoteSync(tx); err != nil {
		t.Fatal(err)
	}
	p.SetGasTip(big.NewInt(2))
	if p.Has(tx.Hash()) {
		t.Fatal("signed tip counted beyond budget")
	}
	p.SetGasTip(big.NewInt(1))
	if err := p.addRemoteSync(tx); err != nil {
		t.Fatal(err)
	}
	rising := types.CopyHeader(h)
	rising.ParentHash, rising.Number, rising.GasUsed = h.Hash(), new(big.Int).Add(h.Number, common.Big1), h.GasLimit
	p.Reset(h, rising)
	if p.Has(tx.Hash()) {
		t.Fatal("budget no longer covers child base fee")
	}
}

func TestNEVMFramePoolRewind(t *testing.T) {
	p, activatedParent, f := framePoolFixture(t, big.NewInt(1000000))
	tx := types.NewTx(f)
	if err := p.addRemoteSync(tx); err != nil {
		t.Fatal(err)
	}
	// The same state and signed nonce cannot authorize an earlier child.
	previous := types.CopyHeader(activatedParent)
	previous.Number.Sub(previous.Number, common.Big1)
	p.Reset(activatedParent, previous)
	if p.Has(tx.Hash()) || p.Nonce(f.Sender) != f.Nonce {
		t.Fatal("Frame stayed executable across a rewind below activation")
	}
	if err := p.addRemoteSync(tx); !errors.Is(err, core.ErrTxTypeNotSupported) {
		t.Fatalf("rewound admission: %v", err)
	}
	p.Reset(previous, activatedParent)
	if err := p.addRemoteSync(tx); err != nil || !p.Has(tx.Hash()) {
		t.Fatalf("approval failed after return to activation height: %v", err)
	}
}

func TestNEVMFramePoolRequireTrue(t *testing.T) {
	pool, _, f := framePoolFixture(t, big.NewInt(1000000))
	f.Frames = append(f.Frames, types.Frame{Mode: types.FrameModeSender, Flags: types.FrameRequireTrue, ExecutionGas: 60000, StateGas: 100000})
	if err := pool.addRemoteSync(types.NewTx(f)); err == nil {
		t.Fatal("accepted checked self-call")
	}
	// A paid application failure does not invalidate sender approval.
	// The target writes and returns false. Admission must not retain writes.
	target := common.Address{19: 0x44, 18: 0x44}
	pool.currentState.SetCode(target, common.FromHex("60015f5560205ff3"), tracing.CodeChangeGenesis)
	f.Frames[1].Target = &target
	tx := types.NewTx(f)
	if err := pool.addRemoteSync(tx); err != nil {
		t.Fatal(err)
	}
	if !pool.Has(tx.Hash()) || pool.currentState.GetNonce(f.Sender) != 1 ||
		pool.currentState.GetState(target, common.Hash{}) != (common.Hash{}) ||
		pool.currentState.GetBalance(f.Sender).Uint64() != 1e12 {
		t.Fatal("pool preflight retained effects or lost authorized transaction")
	}
}
