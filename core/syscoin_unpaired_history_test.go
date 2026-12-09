// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package core

import (
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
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
			receipts := rawdb.ReadRawReceipts(db, block.Hash(), block.NumberU64())
			if n, err := f.chain.InsertReceiptChain(f.blocks[1:2], []types.Receipts{receipts}, 0); n != 0 || !errors.Is(err, ErrSyscoinUnpairedHistory) {
				t.Fatalf("receipt-only import = %d, %v", n, err)
			}
			if err := f.chain.SnapSyncCommitHead(block.Hash()); !errors.Is(err, ErrSyscoinUnpairedHistory) {
				t.Fatalf("snap pivot error = %v", err)
			}
			if got, err := rawdb.ReadSyscoinHeadHash(db); err != nil || got != executed {
				t.Fatalf("executed marker changed to %s, error %v", got, err)
			}
			if err := unchangedGeneration(); err != nil {
				t.Fatalf("disabled history path changed Syscoin metadata: %v", err)
			}
			f.check(t, f.chain, db, 1)
			if _, err := f.chain.InsertChain(f.blocks[1:2]); err != nil {
				t.Fatalf("paired Core replay: %v", err)
			}
			f.check(t, f.chain, db, 2)
		})
	}
}

func TestEthereumSnapCommitStillSupported(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	genesis := &Genesis{Config: params.TestChainConfig}
	chain, err := NewBlockChain(db, DefaultCacheConfigWithScheme(rawdb.HashScheme), genesis, nil, ethash.NewFaker(), vm.Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	if err := chain.SnapSyncCommitHead(chain.CurrentBlock().Hash()); err != nil {
		t.Fatalf("Ethereum snap head commit: %v", err)
	}
}
