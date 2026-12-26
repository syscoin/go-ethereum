// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package miner

import (
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

// SYSCOIN: drain both pending construction and cache access before shutdown.
func TestSyscoinPendingShutdownDrainsAndRejects(t *testing.T) {
	for _, phase := range []string{"assembly", "cached_metadata"} {
		t.Run(phase, func(t *testing.T) {
			config := *params.AllEthashProtocolChanges
			config.SyscoinBlock, config.NexusBlock = big.NewInt(0), big.NewInt(0)
			db, engine := &syscoinPendingTestDB{Database: rawdb.NewMemoryDatabase()}, ethash.NewFaker()
			backend := newTestWorkerBackend(t, &config, engine, db, 0)
			t.Cleanup(func() { backend.txPool.Close(); backend.chain.Stop(); db.Close() })
			miner := New(backend, testConfig, engine)
			entered, resume := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(resume) }) }
			defer release()
			if phase == "assembly" {
				miner.engine = &syscoinPendingEngine{Engine: engine, assembled: entered, resume: resume}
			} else {
				block, _, copied := miner.Pending()
				if block == nil || copied == nil {
					t.Fatal("pending positive control failed")
				}
				if reused, _, nextCopy := miner.Pending(); reused != block || nextCopy == nil || nextCopy == copied {
					t.Fatal("stable pending result did not reuse the block and copy its state")
				}
				// StateDB.Copy now reuses its reader. Pause in the cache hit's
				// metadata check just before the new copy is made.
				check := miner.pending.checkMetadata
				miner.pending.checkMetadata = func() error {
					close(entered)
					<-resume
					return check()
				}
			}
			type response struct {
				block *types.Block
				state *state.StateDB
			}
			callPending := func(results chan<- response) {
				block, _, state := miner.Pending()
				results <- response{block, state}
			}
			active := make(chan response, 1)
			go callPending(active)
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("pending call did not reach its resource access")
			}
			stopped := make(chan struct{}, 2)
			for i := 0; i < cap(stopped); i++ {
				go func() { miner.StopPending(); stopped <- struct{}{} }()
			}
			deadline := time.After(5 * time.Second)
			for !miner.pendingStopped.Load() {
				select {
				case <-deadline:
					t.Fatal("shutdown did not close pending admission")
				case <-time.After(time.Millisecond):
				}
			}
			queued := make(chan response, 4)
			for i := 0; i < cap(queued); i++ {
				go callPending(queued)
			}
			select {
			case <-stopped:
				t.Fatal("shutdown returned during pending resource access")
			case <-time.After(25 * time.Millisecond):
			}
			release()
			select {
			case got := <-active:
				if got.block == nil || got.state == nil {
					t.Fatal("already admitted pending call failed to finish")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("admitted pending call did not finish")
			}
			for i := 0; i < cap(stopped); i++ {
				select {
				case <-stopped:
				case <-time.After(5 * time.Second):
					t.Fatal("concurrent shutdown did not finish")
				}
			}
			for i := 0; i < cap(queued); i++ {
				select {
				case got := <-queued:
					if got.block != nil || got.state != nil {
						t.Fatal("pending call entered after shutdown admission closed")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("queued pending call did not return")
				}
			}
			miner.StopPending()
			if block, receipts, state := miner.Pending(); block != nil || receipts != nil || state != nil {
				t.Fatal("stopped miner returned a cached pending result")
			}
		})
	}
}
