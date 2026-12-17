// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package core

import (
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
)

func TestSyscoinRejectsUnpairedHistory(t *testing.T) {
	for _, scheme := range []string{rawdb.HashScheme, rawdb.PathScheme} {
		t.Run(scheme, func(t *testing.T) {
			db := &syscoinDurabilityDB{Database: rawdb.NewMemoryDatabase()}
			t.Cleanup(func() { db.Close() })
			f := newSyscoinRecoveryFixture(t, scheme, false, db)
			if err := f.chain.SetHead(1); err != nil {
				t.Fatal(err)
			}
			f.check(t, f.chain, db, 1)
			executed, err := rawdb.ReadSyscoinHeadHash(db)
			if err != nil {
				t.Fatal(err)
			}
			unchangedGeneration := f.chain.BeginSyscoinMetadataRead()
			block := f.blocks[1]
			receipts := rawdb.ReadReceiptsRLP(db, block.Hash(), block.NumberU64())
			if len(receipts) == 0 {
				t.Fatal("missing receipt-only import fixture")
			}
			if n, err := f.chain.InsertReceiptChain(f.blocks[1:2], []rlp.RawValue{receipts}, 0); n != 0 || !errors.Is(err, ErrSyscoinUnpairedHistory) {
				t.Fatalf("receipt-only import = %d, %v", n, err)
			}
			// SYSCOIN: neither starting nor completing a snap sync may
			// mutate paired state, even for a known block.
			if err := f.chain.SnapSyncStart(); !errors.Is(err, ErrSyscoinUnpairedHistory) {
				t.Fatalf("snap start error = %v", err)
			}
			for _, v2 := range []bool{false, true} {
				if err := f.chain.SnapSyncComplete(block.Hash(), v2); !errors.Is(err, ErrSyscoinUnpairedHistory) {
					t.Fatalf("snap pivot (v2=%t) error = %v", v2, err)
				}
			}
			if got, err := rawdb.ReadSyscoinHeadHash(db); err != nil || got != executed {
				t.Fatalf("executed marker changed to %s, error %v", got, err)
			}
			if err := unchangedGeneration(); err != nil {
				t.Fatalf("disabled history path changed Syscoin metadata: %v", err)
			}
			f.check(t, f.chain, db, 1)
			f.replay(t, f.chain, db)
		})
	}
}

func TestEthereumSnapCommitStillSupported(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	genesis := &Genesis{Config: params.TestChainConfig}
	chain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig().WithStateScheme(rawdb.HashScheme))
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	if err := chain.SnapSyncStart(); err != nil {
		t.Fatalf("Ethereum snap start: %v", err)
	}
	if err := chain.SnapSyncComplete(chain.CurrentBlock().Hash(), false); err != nil {
		t.Fatalf("Ethereum snap head commit: %v", err)
	}
}
