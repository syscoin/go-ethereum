// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// SYSCOIN: NEVM Frame transaction propagation.
package eth

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
)

type frameRelayObserver struct {
	eth.Backend
	packets chan eth.Packet
}

func (o *frameRelayObserver) Handle(peer *eth.Peer, packet eth.Packet) error {
	select {
	case o.packets <- packet:
	default:
		return fmt.Errorf("unexpected relay packet %T", packet)
	}
	return o.Backend.Handle(peer, packet)
}

// Exercise direct and announced delivery across all advertised versions with in-memory peers. The mock pools
// test the wire envelope and proof-bound ID independently of stateful admission.
func TestFrameTransactionPropagation(t *testing.T) {
	for _, version := range eth.ProtocolVersions {
		t.Run(fmt.Sprintf("eth%d", version), func(t *testing.T) { testFrameTransactionPropagation(t, version) })
	}
}

func testFrameTransactionPropagation(t *testing.T, version uint) {
	source, sink := newTestHandler(ethconfig.FullSync), newTestHandler(ethconfig.FullSync)
	t.Cleanup(source.close)
	t.Cleanup(sink.close)
	source.handler.synced.Store(true)
	sink.handler.synced.Store(true)

	relay := connectFramePeers(t, version, source.handler, sink.handler)
	verify := types.Frame{Mode: types.FrameModeVerify, Flags: types.FrameApprovePayment | types.FrameApproveExecution, ExecutionGas: 50000}
	proof := types.Frame{Mode: types.FrameModeProof, ExecutionGas: 50000, Data: bytes.Repeat([]byte{0x42}, txMaxBroadcastSize)}
	for i, frames := range [][]types.Frame{{verify}, {proof, verify}} {
		tx := types.NewTx(&types.FrameTx{
			ChainID: source.chain.Config().ChainID, Nonce: uint64(i), Sender: testAddr,
			Frames: frames, MaxFee: big.NewInt(1000000000), Tip: big.NewInt(1),
		})
		raw, err := tx.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if tx.Size() != uint64(len(raw)) || (len(raw) > txMaxBroadcastSize) != (i == 1) {
			t.Fatalf("unexpected envelope size: %d bytes, reported %d", len(raw), tx.Size())
		}
		relay(tx, raw)
	}
}

// Both the wire-only and signed-pool tests exercise the ETH handler, including
// handshake, routing, fetch and byte-for-byte delivery. No TCP listener is used.
func connectFramePeers(t *testing.T, version uint, source, sink *handler) func(*types.Transaction, []byte) {
	t.Helper()
	a, b := p2p.MsgPipe()
	t.Cleanup(func() { a.Close() })
	t.Cleanup(func() { b.Close() })
	src := eth.NewPeer(version, p2p.NewPeerPipe(enode.ID{2}, "", nil, a), a, source.txpool, source.blobpool, source.chain.Config())
	dst := eth.NewPeer(version, p2p.NewPeerPipe(enode.ID{1}, "", nil, b), b, sink.txpool, sink.blobpool, sink.chain.Config())
	t.Cleanup(src.Close)
	t.Cleanup(dst.Close)

	observer := &frameRelayObserver{(*ethHandler)(sink), make(chan eth.Packet, 3)}
	ready, done := make(chan struct{}, 2), make(chan error, 2)
	start := func(h *handler, p *eth.Peer, backend eth.Backend) {
		done <- h.runEthPeer(p, func(peer *eth.Peer) error {
			ready <- struct{}{}
			return eth.Handle(backend, peer)
		})
	}
	go start(source, src, (*ethHandler)(source))
	go start(sink, dst, observer)
	// Wait until both peers have finished their initial pool announcements.
	for range 2 {
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("handshake failed: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("handshake timeout")
		}
	}
	events := make(chan core.NewTxsEvent, 2)
	sub := sink.txpool.SubscribeTransactions(events, false)
	t.Cleanup(sub.Unsubscribe)

	return func(tx *types.Transaction, raw []byte) {
		t.Helper()
		if err := source.txpool.Add([]*types.Transaction{tx}, true)[0]; err != nil {
			t.Fatalf("source rejected %s: %v", tx.Hash(), err)
		}
		select {
		case event := <-events:
			if len(event.Txs) != 1 || event.Txs[0].Hash() != tx.Hash() {
				t.Fatal("Frame transaction ID changed on relay")
			}
			got, err := event.Txs[0].MarshalBinary()
			if err != nil || !bytes.Equal(raw, got) {
				t.Fatalf("Frame envelope changed on relay: %v", err)
			}
		case err := <-done:
			t.Fatalf("relay failed: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("relay timeout")
		}
		// Packets are recorded before forwarding them to the receiving pool.
		if len(raw) <= txMaxBroadcastSize {
			if len(observer.packets) != 1 {
				t.Fatal("expected one direct broadcast")
			}
			if _, ok := (<-observer.packets).(*eth.TransactionsPacket); !ok {
				t.Fatal("small Frame was not broadcast directly")
			}
		} else {
			if len(observer.packets) != 2 {
				t.Fatal("expected an announcement and a fetched response")
			}
			var kinds []byte
			var sizes []uint32
			var hashes []common.Hash
			switch ann := (<-observer.packets).(type) {
			case *eth.NewPooledTransactionHashesPacket71:
				if version >= eth.ETH72 {
					t.Fatal("missing custody bitmap")
				}
				kinds, sizes, hashes = ann.Types, ann.Sizes, ann.Hashes
			case *eth.NewPooledTransactionHashesPacket72:
				if version < eth.ETH72 {
					t.Fatal("unexpected custody bitmap")
				}
				kinds, sizes, hashes = ann.Types, ann.Sizes, ann.Hashes
			default:
				t.Fatalf("wrong announcement type %T", ann)
			}
			if !bytes.Equal(kinds, []byte{types.FrameTxType}) || len(sizes) != 1 || sizes[0] != uint32(len(raw)) || len(hashes) != 1 || hashes[0] != tx.Hash() {
				t.Fatalf("wrong Frame announcement: %v %v %v", kinds, sizes, hashes)
			}
			if _, ok := (<-observer.packets).(*eth.PooledTransactionsPacket); !ok {
				t.Fatal("large Frame was not fetched by hash")
			}
		}
	}
}
