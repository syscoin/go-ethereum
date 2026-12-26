// Copyright 2026 The go-ethereum Authors
// This file is part of go-ethereum.

package main

import (
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/eth/downloader"
	"github.com/ethereum/go-ethereum/ethdb/leveldb"
	"github.com/ethereum/go-ethereum/event"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/params"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

// SYSCOIN: An arbitrary development sync target cannot substitute for a
// Core-certified head, even when it is a well-formed block hash.
func TestNEVMRejectsSyncOverride(t *testing.T) {
	geth := runGeth(t, "--tanenbaum", "--syscoin.statebootstrap.disable",
		"--nodiscover", "--port", "0", "--synctarget", common.HexToHash("0x01").Hex())
	geth.Expect("Fatal: --synctarget is incompatible with Core-controlled NEVM sync\n")
	geth.ExpectExit()
	if code := geth.ExitStatus(); code != 1 {
		t.Fatalf("exit status %d, want 1", code)
	}
}

// SYSCOIN: Exercise the CLI watcher against real completion and head events.
func TestExitWhenSyncedHeadFreshness(t *testing.T) {
	for _, scenario := range []string{"stale_done_then_fresh_block", "fresh_block_before_done", "failed_before_done"} {
		t.Run(scenario, func(t *testing.T) {
			cfg := *params.AllEthashProtocolChanges
			cfg.SyscoinBlock = big.NewInt(0)
			now := time.Now()
			genesis := &core.Genesis{Config: &cfg, Timestamp: uint64(now.Add(-15 * time.Minute).Unix())}
			engine := ethash.NewFaker()
			kv, err := leveldb.New(t.TempDir(), 16, 16, "", false)
			if err != nil {
				t.Fatal(err)
			}
			db := rawdb.NewDatabase(kv)
			defer db.Close()
			chain, err := core.NewBlockChain(db, genesis, engine, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer chain.Stop()
			stack, err := node.New(&node.Config{DataDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			defer stack.Close()
			var updates event.FeedOf[downloader.SyncEvent]
			exitWhenNEVMSynced(stack, chain, updates.Subscribe)
			stopped := make(chan struct{})
			go func() { stack.Wait(); close(stopped) }()
			checkRunning := func() {
				t.Helper()
				select {
				case <-stopped:
					t.Fatal("closed before synchronization and head freshness were both satisfied")
				case <-time.After(100 * time.Millisecond):
				}
			}
			oldHead := chain.CurrentBlock()
			postDone := func(head *types.Header) {
				t.Helper()
				if updates.Send(downloader.SyncEvent{Type: downloader.SyncCompleted, Latest: head}) != 1 {
					t.Fatal("completion listener was not registered")
				}
			}
			switch scenario {
			case "stale_done_then_fresh_block":
				postDone(oldHead)
				checkRunning()
			case "failed_before_done":
				updates.Send(downloader.SyncEvent{Type: downloader.SyncStarted})
				updates.Send(downloader.SyncEvent{Type: downloader.SyncFailed})
			}
			gendb, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 1, func(_ int, b *core.BlockGen) {
				b.OffsetTime(now.Unix() - int64(b.Timestamp()))
			})
			defer gendb.Close()
			block := blocks[0]
			block.NevmBlockConnect = &types.NEVMBlockConnect{Block: block, Sysblockhash: string(common.HexToHash("0x01").Bytes()), Diff: &wire.NEVMAddressDiff{}}
			if _, err := chain.InsertChain(blocks); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "fresh_block_before_done":
				checkRunning()
				postDone(oldHead)
			case "failed_before_done":
				checkRunning()
				postDone(chain.CurrentBlock())
			}
			select {
			case <-stopped:
			case <-time.After(5 * time.Second):
				t.Fatal("fresh synchronized head did not close the node")
			}
		})
	}
}
