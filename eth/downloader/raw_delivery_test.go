// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

// SYSCOIN: Core may signal networking independently from the downloader.
package downloader

import (
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/types"
)

type nevmEventChain struct {
	BlockChain
	head *types.Header
}

func (c nevmEventChain) CurrentHeader() *types.Header { return c.head }

func TestNEVMSyncEvents(t *testing.T) {
	head := chain.blocks[0].Header()
	d := &Downloader{blockchain: nevmEventChain{head: head}, quitCh: make(chan struct{})}
	d.mode.Store(uint32(SnapSync))
	close(d.quitCh) // Peer sync is disabled before Core signals readiness.
	starts := make(chan StartNetworkEvent, 1)
	completions := make(chan SyncEvent, 1)
	start := d.SubscribeStartNetworkEvents(starts)
	done := d.SubscribeSyncEvents(completions)
	defer d.scope.Close()
	if err := d.StartNetworkEvent(); err != nil {
		t.Fatal(err)
	}
	if len(starts) != 1 || len(completions) != 0 {
		t.Fatal("network start was not isolated from sync completion")
	}
	<-starts
	d.DoneEvent()
	select {
	case event := <-completions:
		if event.Type != SyncCompleted || event.Mode != SnapSync || event.Latest != head || event.Err != nil {
			t.Fatalf("unexpected completion: %+v", event)
		}
	default:
		t.Fatal("missing completion event")
	}
	d.CloseNEVMSubscriptions()
	<-start.Err()
	<-done.Err()
	if d.StartNetworkEvent() != errCanceled {
		t.Fatal("network event accepted after shutdown")
	}
}

func TestNEVMSubscriptionShutdown(t *testing.T) {
	d := &Downloader{blockchain: nevmEventChain{head: chain.blocks[0].Header()}}
	starts := make(chan StartNetworkEvent)
	done := make(chan SyncEvent)
	d.SubscribeStartNetworkEvents(starts)
	d.SubscribeStartNetworkEvents(make(chan StartNetworkEvent))
	d.SubscribeSyncEvents(done)
	d.SubscribeSyncEvents(make(chan SyncEvent))
	defer d.CloseNEVMSubscriptions()
	joined := make(chan bool, 2)
	go func() { _ = d.StartNetworkEvent(); joined <- true }()
	go func() { d.DoneEvent(); joined <- true }()
	timeout := time.After(5 * time.Second)
	select {
	case <-starts:
	case <-timeout:
		t.Fatal("start event blocked")
	}
	select {
	case <-done:
	case <-timeout:
		t.Fatal("completion event blocked")
	}
	d.CloseNEVMSubscriptions()
	if d.SubscribeStartNetworkEvents(starts) != nil || d.SubscribeSyncEvents(done) != nil {
		t.Fatal("accepted subscription after shutdown")
	}
	for range 2 {
		select {
		case <-joined:
		case <-timeout:
			t.Fatal("shutdown did not release event sender")
		}
	}
}
