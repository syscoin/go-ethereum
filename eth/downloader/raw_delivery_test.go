// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// SYSCOIN: Security regression coverage.
package downloader

import (
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

func newRawDeliveryQueue(t *testing.T, receipt bool, reserve bool) (*queue, *types.Block) {
	t.Helper()
	q := newQueue(10, 10)
	q.Prepare(1, SnapSync)
	block := chain.blocks[0]
	q.Schedule([]*types.Header{block.Header()}, []common.Hash{block.Hash()}, 1)
	if reserve {
		var req *fetchRequest
		if receipt {
			req, _, _ = q.ReserveReceipts(dummyPeer("raw-peer"), 1)
		} else {
			req, _, _ = q.ReserveBodies(dummyPeer("raw-peer"), 1)
		}
		if req == nil {
			t.Fatal("fixture did not reserve a request")
		}
	}
	return q, block
}

func TestRawDeliveryAuthenticatesBeforeDecoding(t *testing.T) {
	for _, receipt := range []bool{false, true} {
		for _, requested := range []bool{false, true} {
			q, block := newRawDeliveryQueue(t, receipt, requested)
			want := errNoFetchesPending
			var err error
			if receipt {
				if requested {
					want = errInvalidReceipt
				}
				_, err = q.DeliverReceipts("raw-peer", []rlp.RawValue{{0xff}}, []common.Hash{common.MaxHash})
			} else {
				if requested {
					want = errInvalidBody
				}
				body := eth.BlockBody{}
				// A scalar is not a transaction. Item decoding would wrap the error.
				if err := rlp.DecodeBytes([]byte{0xc1, 0x01}, &body.Transactions); err != nil {
					t.Fatal(err)
				}
				metadata := eth.BlockBodyHashes{TransactionRoots: []common.Hash{common.MaxHash}, UncleHashes: []common.Hash{block.UncleHash()}}
				_, err = q.DeliverBodies("raw-peer", metadata, []eth.BlockBody{body})
			}
			if err != want {
				t.Fatalf("unauthenticated response error %v, want %v", err, want)
			}
		}
	}
}

func TestRawBodyDelivery(t *testing.T) {
	q, block := newRawDeliveryQueue(t, false, true)
	txs, err := rlp.EncodeToRawList([]*types.Transaction(block.Transactions()))
	if err != nil {
		t.Fatal(err)
	}
	body := eth.BlockBody{Transactions: txs}
	h := block.Header()
	meta := eth.BlockBodyHashes{TransactionRoots: []common.Hash{h.TxHash}, UncleHashes: []common.Hash{h.UncleHash}}
	accepted, err := q.DeliverBodies("raw-peer", meta, []eth.BlockBody{body})
	if err != nil || accepted != 1 {
		t.Fatalf("valid raw body: accepted %d, error %v", accepted, err)
	}
	if _, err := q.DeliverBodies("raw-peer", meta, []eth.BlockBody{body}); err != errNoFetchesPending {
		t.Fatal("duplicate raw body accepted")
	}
}

func TestRawReceiptDelivery(t *testing.T) {
	receipts := types.Receipts{{Status: 1, CumulativeGasUsed: 21000, Logs: []*types.Log{{Address: common.Address{1}, Topics: []common.Hash{{2}}, Data: []byte{3}}}}}
	encoded, err := rlp.EncodeToBytes(receipts)
	if err != nil {
		t.Fatal(err)
	}
	header := chain.blocks[0].Header()
	header.ReceiptHash = types.DeriveSha(receipts, trie.NewStackTrie(nil))
	q := newQueue(10, 10)
	q.Prepare(1, SnapSync)
	q.Schedule([]*types.Header{header}, []common.Hash{header.Hash()}, 1)
	if req, _, _ := q.ReserveReceipts(dummyPeer("raw-peer"), 1); req == nil {
		t.Fatal("fixture did not reserve receipts")
	}
	accepted, err := q.DeliverReceipts("raw-peer", []rlp.RawValue{encoded}, []common.Hash{header.ReceiptHash})
	if err != nil || accepted != 1 {
		t.Fatalf("valid raw receipts: accepted %d, error %v", accepted, err)
	}
}

func TestIncompleteDeliveriesReleaseReservation(t *testing.T) {
	body, _ := newRawDeliveryQueue(t, false, true)
	if n, err := body.DeliverBodies("raw-peer", eth.BlockBodyHashes{}, []eth.BlockBody{{}}); n != 0 || err != errInvalidBody {
		t.Fatalf("body result %d, %v", n, err)
	}
	if req, _, _ := body.ReserveBodies(dummyPeer("next-peer"), 1); req == nil {
		t.Fatal("body was not returned to the queue")
	}
	receipts, _ := newRawDeliveryQueue(t, true, true)
	if n, err := receipts.DeliverReceipts("raw-peer", []rlp.RawValue{rlp.RawValue{0xc0}}, nil); n != 0 || err != errInvalidReceipt {
		t.Fatalf("receipt result %d, %v", n, err)
	}
	if req, _, _ := receipts.ReserveReceipts(dummyPeer("next-peer"), 1); req == nil {
		t.Fatal("receipts were not returned to the queue")
	}
}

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
