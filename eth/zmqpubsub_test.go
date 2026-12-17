// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package eth

import (
	"context"
	"math/big"
	"testing"
	"time"

	"bytes"

	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/eth/downloader"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/params"
	"github.com/go-zeromq/zmq4"
)

// SYSCOIN: the legacy REP acknowledgment precedes peer activation. Check the
// wire response and the separate downloader event over an isolated loopback pair.
func TestLegacyNEVMNetworkStart(t *testing.T) {
	stack, err := node.New(&node.Config{P2P: p2p.Config{
		ListenAddr: "127.0.0.1:0", NoDiscovery: true, NoDial: true, MaxPeers: 1,
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stack.Close() })
	genesis := &core.Genesis{GasLimit: 30_000_000, BaseFee: big.NewInt(params.InitialBaseFee)}
	rules := *params.AllEthashProtocolChanges
	rules.SyscoinBlock = big.NewInt(0)
	genesis.Config = &rules
	cfg := ethconfig.Defaults
	cfg.Genesis, cfg.SyncMode = genesis, ethconfig.FullSync
	cfg.TrieCleanCache, cfg.TrieDirtyCache, cfg.SnapshotCache = 16, 16, 0
	cfg.TxPool.Journal, cfg.BlobPool.Datadir = "", ""
	cfg.TxPool.NoLocals, cfg.LogNoHistory = true, true
	cfg.NEVMPubEP = "tcp://127.0.0.1:0"
	service, err := New(stack, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan downloader.SyncEvent, 1)
	sub := service.Downloader().SubscribeSyncEvents(done)
	defer sub.Unsubscribe()
	service.lock.Lock()
	service.timeLastBlock = time.Now().Add(time.Hour).Unix()
	service.lock.Unlock()
	if err := stack.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client := zmq4.NewReq(ctx, zmq4.WithTimeout(5*time.Second))
	defer client.Close()
	if err := client.Dial("tcp://" + service.zmqRep.rep.Addr().String()); err != nil {
		t.Fatal(err)
	}
	request := func(topic, data string, expected ...string) {
		t.Helper()
		if err := client.SendMulti(zmq4.NewMsgFrom([]byte(topic), []byte(data))); err != nil {
			t.Fatal(err)
		}
		reply, err := client.Recv()
		if err != nil {
			t.Fatal(err)
		}
		if len(reply.Frames) != len(expected)+1 || string(reply.Frames[0]) != topic {
			t.Fatalf("unexpected %s framing: %q", topic, reply.Frames)
		}
		for i, value := range expected {
			if string(reply.Frames[i+1]) != value {
				t.Fatalf("%s reply %q, want %q", topic, reply.Frames[1:], expected)
			}
		}
	}
	request("nevmblockinfo", "nevmblockinfo", "0")
	db, blocks, _ := core.GenerateChainWithGenesis(genesis, service.engine, 2, func(_ int, b *core.BlockGen) {
		b.SetDifficulty(big.NewInt(1))
	})
	defer db.Close()
	connect := func(i int) {
		t.Helper()
		if err := service.AddBlock(makeNEVMConnect(blocks[i], bytes.Repeat([]byte{byte(i + 1)}, 32))); err != nil {
			t.Fatal(err)
		}
		service.lock.Lock()
		service.timeLastBlock = time.Now().Add(time.Hour).Unix()
		service.lock.Unlock()
	}
	connect(0)
	request("nevmblockinfo", "nevmblockinfo", "0")
	request("nevmcomms", "\fstartnetwork", "ack")
	request("nevmblockinfo", "nevmblockinfo", "1")
	// A block arriving during the quiet interval must not start another partial batch.
	connect(1)
	request("nevmblockinfo", "nevmblockinfo", "2")
	if service.handler.running.Load() {
		t.Fatal("peer handler started before the end of the quiet period")
	}
	service.lock.Lock()
	service.timeLastBlock = time.Now().Add(-6 * time.Second).Unix()
	service.lock.Unlock()
	select {
	case ev := <-done:
		if ev.Type != downloader.SyncCompleted || ev.Latest == nil || !service.handler.running.Load() {
			t.Fatalf("expected completion after peer startup, got %+v", ev)
		}
	case <-ctx.Done():
		t.Fatal("missed Core networking request")
	}
	if err := client.SendMulti(zmq4.NewMsgFrom([]byte("nevmcomms"), []byte("\ndisconnect"))); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() {
		stack.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("Core disconnect did not close the node")
	}
}
