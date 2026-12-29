// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package fetcher

import (
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

func TestNEVMFrameBudgetPerPeer(t *testing.T) {
	f := newTestTxFetcher()
	now := time.Unix(100, 0)
	f.realTime = func() time.Time { return now }
	frame := types.NewTx(&types.FrameTx{ChainID: big.NewInt(57), MaxFee: big.NewInt(1000000000), Tip: big.NewInt(1), Frames: []types.Frame{{Mode: types.FrameModeVerify, Flags: types.FrameApproveExecution | types.FrameApprovePayment, ExecutionGas: params.MaxTxGas - 30000, StateGas: 60000, Value: new(big.Int)}}})
	plain := types.NewTx(&types.LegacyTx{})
	if frame.Gas() <= params.MaxTxGas {
		t.Fatal("fixture must consume more than one share")
	}
	if err := f.addPeerTxs("alice", []*types.Transaction{frame})[0]; err != nil {
		t.Fatal(err)
	}
	f.addTxs = func(txs []*types.Transaction) []error {
		if len(txs) != 2 || txs[0] != plain || txs[1] != plain {
			t.Fatal("unexpected peer batch")
		}
		return []error{nil, txpool.ErrAlreadyKnown}
	}
	errs := f.addPeerTxs("alice", []*types.Transaction{plain, frame, plain})
	if len(errs) != 3 || errs[0] != nil || !errors.Is(errs[1], txpool.ErrFrameBusy) || !errors.Is(errs[2], txpool.ErrAlreadyKnown) {
		t.Fatalf("mixed results %v", errs)
	}
	f.addTxs = func(txs []*types.Transaction) []error { return make([]error, len(txs)) }
	if err := f.addPeerTxs("bob", []*types.Transaction{frame})[0]; err != nil {
		t.Fatalf("second peer: %v", err)
	}
	now = now.Add(2 * time.Second)
	if err := f.addPeerTxs("alice", []*types.Transaction{frame})[0]; err != nil {
		t.Fatalf("refill: %v", err)
	}
}
