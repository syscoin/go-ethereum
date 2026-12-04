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
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/eth/downloader"
	"github.com/ethereum/go-ethereum/ethdb/leveldb"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/params"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

// SYSCOIN: Exercise the CLI watcher against real completion and head events.
func TestExitWhenSyncedHeadFreshness(t *testing.T) {
	for _, scenario := range []string{"stale_done_then_fresh_block", "fresh_block_before_done", "ordinary_downloader"} {
		t.Run(scenario, func(t *testing.T) {
			nevm := scenario != "ordinary_downloader"
			cfg := *params.AllEthashProtocolChanges
			if nevm {
				cfg.SyscoinBlock = big.NewInt(0)
			}
			now := time.Now()
			genesis := &core.Genesis{Config: &cfg, Timestamp: uint64(now.Add(-15 * time.Minute).Unix())}
			engine := ethash.NewFaker()
			kv, err := leveldb.New(t.TempDir(), 16, 16, "", false)
			if err != nil {
				t.Fatal(err)
			}
			db := rawdb.NewDatabase(kv)
			defer db.Close()
			chain, err := core.NewBlockChain(db, core.DefaultCacheConfigWithScheme(rawdb.HashScheme), genesis, nil, engine, vm.Config{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer chain.Stop()
			stack, err := node.New(&node.Config{DataDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			defer stack.Close()
			defer stack.EventMux().Stop()
			exitWhenSynced(stack, chain)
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
				if err := stack.EventMux().Post(downloader.DoneEvent{Latest: head}); err != nil {
					t.Fatal(err)
				}
			}
			if scenario != "fresh_block_before_done" {
				postDone(oldHead)
				checkRunning()
			}
			gendb, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 1, func(_ int, b *core.BlockGen) {
				b.OffsetTime(now.Unix() - int64(b.Timestamp()))
			})
			defer gendb.Close()
			if nevm {
				block := blocks[0]
				block.NevmBlockConnect = &types.NEVMBlockConnect{Block: block, Sysblockhash: string(common.HexToHash("0x01").Bytes()), Diff: &wire.NEVMAddressDiff{}}
			}
			if _, err := chain.InsertChain(blocks); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "fresh_block_before_done":
				checkRunning()
				postDone(oldHead)
			case "ordinary_downloader":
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
