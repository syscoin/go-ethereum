// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package core

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
)

// SYSCOIN: execution precedes publication of the carrier's own checkpoint.
func TestBTCCheckpointExecutionHeight(t *testing.T) {
	hc := newBTCCheckpointTestHeaderChain(t)
	first, second := testBTCCheckpointHash(1), testBTCCheckpointHash(2)
	for _, n := range []uint64{8, 9, 10, 99, 100, 101} {
		rawdb.WriteCanonicalHash(hc.chainDb, common.BigToHash(new(big.Int).SetUint64(n)), n)
	}

	if err := hc.WriteBTCCheckpoint(hc.chainDb, 9, first); err != nil {
		t.Fatal(err)
	}

	if err := hc.WriteBTCCheckpoint(hc.chainDb, 100, second); err != nil {
		t.Fatal(err)
	}
	hc.SetCurrentHeader(&types.Header{Number: big.NewInt(101), Difficulty: big.NewInt(1)})
	check := func(h *HeaderChain, n, want uint64) {
		t.Helper()
		header := &types.Header{Number: new(big.Int).SetUint64(n), ParentHash: common.BigToHash(new(big.Int).SetUint64(n - 1)), Difficulty: big.NewInt(1)}
		ctx := NewEVMBlockContext(header, h, nil)
		if got := ctx.BTCCheckpointLastIndex(); got != want {
			t.Errorf("block %d last checkpoint %d, want %d", n, got, want)
		}
		for i, hash := range []common.Hash{first, second} {
			index := uint64(i + 1)
			var expected uint64
			var expectedHash []byte
			if index <= want {
				expected = index
				expectedHash = hash.Bytes()
			}
			if got := ctx.BTCCheckpointIndex(hash); got != expected {
				t.Errorf("block %d checkpoint %d visible at %d, want %d", n, index, got, expected)
			}
			if !bytes.Equal(ctx.BTCCheckpointHashByIndex(index), expectedHash) {
				t.Errorf("block %d returned wrong hash for checkpoint %d", n, index)
			}
		}
	}
	for _, n := range []uint64{9, 10, 100, 101} {
		want := uint64(0)
		if n > 9 {
			want++
		}
		if n > 100 {
			want++
		}
		check(hc, n, want)
	}
	fresh, err := NewHeaderChain(hc.chainDb, hc.Config(), hc.Engine(), func() bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	fresh.SetCurrentHeader(hc.CurrentHeader())
	check(fresh, 100, 1)
}

func TestBTCCheckpointHistoryPublication(t *testing.T) {
	hc := newBTCCheckpointTestHeaderChain(t)
	db := hc.chainDb
	hash := testBTCCheckpointHash(92)
	rawdb.WriteCanonicalHash(db, hash, 90)
	at := func(want uint64) {
		t.Helper()
		if got, err := hc.btcCheckpointLimit(t.Context(), 90, hash); err != nil || got != want {
			t.Fatalf("height 90 limit %d, %v; want %d", got, err, want)
		}
	}
	at(0)
	batch := hc.newSyscoinCacheBatch(db.NewBatch())

	if err := hc.WriteBTCCheckpoint(batch, 9, testBTCCheckpointHash(1)); err != nil {
		t.Fatal(err)
	}

	if err := hc.WriteBTCCheckpoint(batch, 100, testBTCCheckpointHash(2)); err != nil {
		t.Fatal(err)
	}
	at(0)
	if err := batch.Write(); err != nil {
		t.Fatal(err)
	}
	at(1)
	if _, err := hc.btcCheckpointLimit(t.Context(), 90, testBTCCheckpointHash(93)); err == nil {
		t.Fatal("accepted a different canonical branch")
	}

	if err := hc.DeleteBTCCheckpoint(db, 100); err != nil {
		t.Fatal(err)
	}
	at(1)
	failed := hc.newSyscoinCacheBatch(&failingBTCCheckpointBatch{Batch: db.NewBatch(), err: errors.New("write failure")})

	if err := hc.WriteBTCCheckpoint(failed, 80, testBTCCheckpointHash(3)); err != nil {
		t.Fatal(err)
	}
	if err := failed.Write(); err == nil {
		t.Fatal("injected failure did not fail")
	}
	at(1)

	if err := hc.WriteBTCCheckpoint(db, 80, testBTCCheckpointHash(3)); err != nil {
		t.Fatal(err)
	}
	at(2)
}
