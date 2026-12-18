// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// SYSCOIN: Security regression coverage.
package eth

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/p2p/tracker"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

func encodeRawList(content []byte) []byte {
	w := rlp.NewEncoderBuffer(nil)
	list := w.List()
	w.Write(content)
	w.ListEnd(list)
	encoded := w.ToBytes()
	w.Flush()
	return encoded
}

func TestTransactionBroadcastDecodeLimit(t *testing.T) {
	minimal := types.NewTx(&types.LegacyTx{})
	raw, err := rlp.EncodeToBytes(minimal)
	if err != nil {
		t.Fatal(err)
	}
	for _, count := range []int{maxTransactionAnnouncements, maxTransactionAnnouncements + 1, 1000000} {
		encoded := encodeRawList(bytes.Repeat(raw, count))
		if len(encoded) > maxMessageSize {
			t.Fatal("hostile fixture exceeds wire limit")
		}
		peer := &Peer{}
		err := handleTransactions(new(testBackend), decoder{encoded}, peer)
		if count <= maxTransactionAnnouncements {
			if err != nil {
				t.Fatalf("valid broadcast: %v", err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "too many transactions") {
			t.Fatalf("oversized broadcast of %d transactions: %v", count, err)
		}
		if count == 1000000 {
			allocs := testing.AllocsPerRun(1, func() { handleTransactions(new(testBackend), decoder{encoded}, peer) })
			if allocs > 100 {
				t.Fatalf("oversized broadcast allocated transaction objects: %.0f allocations", allocs)
			}
		}
	}
}

func TestRawResponseRejectsNestedShapeBeforeDispatch(t *testing.T) {
	tiny := rlp.RawValue(encodeRawList(bytes.Repeat([]byte{0xc1, 0x80}, 100000)))
	for _, test := range []struct {
		name    string
		code    uint64
		handler msgHandler
		items   interface{}
	}{
		{"transactions", BlockBodiesMsg, handleBlockBodies, [][]rlp.RawValue{{tiny, {0xc0}}}},
		{"withdrawals", BlockBodiesMsg, handleBlockBodies, [][]rlp.RawValue{{{0xc0}, {0xc0}, tiny}}},
		{"receipts", ReceiptsMsg, handleReceipts69, []rlp.RawValue{tiny}},
	} {
		t.Run(test.name, func(t *testing.T) {
			peer := NewPeer(ETH69, p2p.NewPeer(enode.ID{}, "test", nil), new(responseTestRW), nil, nil, nil)
			defer peer.Close()
			if err := peer.tracker.Track(tracker.Request{ID: 7, RespCode: test.code, Size: 1}); err != nil {
				t.Fatal(err)
			}
			encoded, err := rlp.EncodeToBytes([]interface{}{uint64(7), test.items})
			if err != nil {
				t.Fatal(err)
			}
			err = test.handler(new(testBackend), decoder{encoded}, peer)
			if err == nil || !strings.Contains(err.Error(), "bytes") {
				t.Fatalf("nested shape not rejected: %v", err)
			}
		})
	}
}

func TestTransactionAnnouncementDecodeLimit(t *testing.T) {
	for _, withMask := range []bool{false, true} {
		for _, field := range []string{"types", "sizes", "hashes", "valid"} {
			count := maxTransactionAnnouncements
			fields := []any{make([]byte, count), make([]uint32, count), make([]common.Hash, count)}
			switch field {
			case "types":
				fields[0] = make([]byte, count+1)
			case "sizes":
				fields[1] = rlp.RawValue(encodeRawList(bytes.Repeat([]byte{0x80}, 1000000)))
			case "hashes":
				fields[2] = make([]common.Hash, count+1)
			}
			mask := types.CustodyBitmap{1, 2}
			if withMask {
				fields = append(fields, mask)
			}
			encoded, err := rlp.EncodeToBytes(fields)
			if err != nil {
				t.Fatal(err)
			}
			var ann NewPooledTransactionHashesPacket71
			var ann72 NewPooledTransactionHashesPacket72
			if withMask {
				err = rlp.DecodeBytes(encoded, &ann72)
				ann.Types, ann.Sizes, ann.Hashes = ann72.Types, ann72.Sizes, ann72.Hashes
			} else {
				err = rlp.DecodeBytes(encoded, &ann)
			}
			if field == "valid" {
				if err != nil || len(ann.Hashes) != count || (withMask && ann72.Mask != mask) {
					t.Fatalf("valid announcement (mask=%v): %v", withMask, err)
				}
			} else if err == nil || ann.Sizes != nil || ann.Hashes != nil {
				t.Fatalf("oversized %s decoded (mask=%v): %v", field, withMask, err)
			}
		}
	}
}

func TestRawBodyAndReceiptHashing(t *testing.T) {
	txs := make(types.Transactions, 260)
	for i := range txs {
		switch i % 3 {
		case 0:
			txs[i] = types.NewTx(&types.LegacyTx{Nonce: uint64(i)})
		case 1:
			txs[i] = types.NewTx(&types.AccessListTx{Nonce: uint64(i)})
		case 2:
			txs[i] = types.NewTx(&types.DynamicFeeTx{Nonce: uint64(i)})
		}
	}
	txs[128] = types.NewTx(&types.FrameTx{
		ChainID: common.Big1, Nonce: 128, Sender: common.Address{1}, MaxFee: big.NewInt(1000000),
		Frames: []types.Frame{{Mode: types.FrameModeVerify, Flags: types.FrameApprovePayment | types.FrameApproveExecution, ExecutionGas: 50000}},
	})
	// A consensus body is not subject to the mempool's individual size limit.
	txs[0] = types.NewTx(&types.LegacyTx{Data: make([]byte, 256*1024)})
	wds := types.Withdrawals{{Index: 1, Address: common.Address{1}}}
	uncles := []*types.Header{{Number: common.Big1}}
	for _, withdrawals := range []types.Withdrawals{nil, {}, wds} {
		body := &types.Body{Transactions: txs, Uncles: uncles, Withdrawals: withdrawals}
		encoded, err := rlp.EncodeToBytes(body)
		if err != nil {
			t.Fatal(err)
		}
		var raw BlockBody
		if err := rlp.DecodeBytes(encoded, &raw); err != nil {
			t.Fatal(err)
		}
		if err := checkBodyItemCounts(&raw); err != nil {
			t.Fatal(err)
		}
		hashes := hashBodyParts([]BlockBody{raw})
		hasher := trie.NewStackTrie(nil)
		if hashes.TransactionRoots[0] != types.DeriveSha(txs, hasher) || hashes.UncleHashes[0] != types.CalcUncleHash(uncles) {
			t.Fatal("raw body roots differ from decoded roots")
		}
		if withdrawals != nil && hashes.WithdrawalRoots[0] != types.DeriveSha(withdrawals, hasher) {
			t.Fatal("raw withdrawal root differs")
		}
		decoded, err := raw.Transactions.Items()
		if err != nil || len(decoded) != len(txs) || (raw.Withdrawals == nil) != (withdrawals == nil) {
			t.Fatalf("body round trip: %v", err)
		}
	}
	receipts := make(types.Receipts, 260)
	for i := range receipts {
		receipts[i] = &types.Receipt{Type: txs[i].Type(), Status: 1, CumulativeGasUsed: uint64(i + 1), Logs: []*types.Log{{Address: common.Address{byte(i)}, Topics: []common.Hash{{1}}, Data: []byte{1, 2}}}}
	}
	if err := receipts[128].SetFrameResults(common.Address{1}, []types.FrameReceipt{{Status: types.ReceiptStatusSuccessful, Logs: receipts[128].Logs}}); err != nil {
		t.Fatal(err)
	}
	for _, r := range receipts {
		r.Bloom = types.CreateBloom(r)
	}
	encoded, err := rlp.EncodeToBytes(NewReceiptList(receipts))
	if err != nil {
		t.Fatal(err)
	}
	var decoded ReceiptList
	if err := rlp.DecodeBytes(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if got := types.DeriveSha(decoded.Derivable(), trie.NewStackTrie(nil)); got != types.DeriveSha(receipts, trie.NewStackTrie(nil)) {
		t.Fatal("raw receipt root differs from decoded root")
	}
}

// Serve compact receipts from disk and verify both upstream reply wrappers.
func TestFrameReceiptResponse(t *testing.T) {
	for _, version := range ProtocolVersions {
		t.Run(fmt.Sprintf("eth%d", version), func(t *testing.T) { testFrameReceiptResponse(t, version) })
	}
}

func testFrameReceiptResponse(t *testing.T, version uint) {
	backend := newTestBackend(0)
	defer backend.close()
	tx := types.NewTx(&types.FrameTx{
		ChainID: backend.chain.Config().ChainID, Sender: testAddr, MaxFee: big.NewInt(1000000),
		Frames: []types.Frame{
			{Mode: types.FrameModeVerify, Flags: types.FrameApprovePayment | types.FrameApproveExecution, ExecutionGas: 50000},
			{Mode: types.FrameModeSender, ExecutionGas: 50000},
		},
	})
	intrinsic, floor, _, err := tx.FrameTx().GasLimits()
	if err != nil {
		t.Fatal(err)
	}
	receipt := &types.Receipt{CumulativeGasUsed: max(floor, intrinsic+21000)}
	if err := receipt.SetFrameResults(testAddr, []types.FrameReceipt{
		{Status: types.ReceiptStatusSuccessful, GasUsed: types.FrameGasUsed{Execution: 10000}},
		{Status: types.ReceiptStatusSuccessful, GasUsed: types.FrameGasUsed{Execution: 11000}, Logs: []*types.Log{{Address: testAddr, Data: []byte{1, 2}}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := receipt.ValidateFrameResults(tx); err != nil {
		t.Fatal(err)
	}
	receipts := types.Receipts{receipt}
	header := &types.Header{Number: common.Big1, BaseFee: common.Big1, GasLimit: tx.Gas(), GasUsed: receipt.CumulativeGasUsed}
	body := &types.Body{Transactions: types.Transactions{tx}}
	block := types.NewBlock(header, body, receipts, trie.NewStackTrie(nil))
	rawdb.WriteBlock(backend.db, block)
	rawdb.WriteReceipts(backend.db, block.Hash(), block.NumberU64(), receipts)
	disk := rawdb.ReadReceiptsRLP(backend.db, block.Hash(), block.NumberU64())
	rw := new(responseTestRW)
	peer := NewPeer(version, p2p.NewPeer(enode.ID{}, "test", nil), rw, nil, nil, backend.chain.Config())
	defer peer.Close()
	sink := make(chan *Response)
	hashes := []common.Hash{block.Hash()}
	req, err := peer.RequestReceipts(hashes, []uint64{block.NumberU64()}, []uint64{block.GasUsed()}, []uint64{block.Time()}, sink)
	if err != nil {
		t.Fatal(err)
	}
	defer req.Close()
	var packet any
	var handler msgHandler
	if version == ETH69 {
		packet = ReceiptsPacket69{RequestId: rw.id, List: ServiceGetReceiptsQuery69(backend.chain, hashes)}
		handler = handleReceipts69
	} else {
		answer, incomplete := serviceGetReceiptsQuery70(backend.chain, hashes, 0)
		if incomplete {
			t.Fatal("small receipt split")
		}
		packet = ReceiptsPacket70{RequestId: rw.id, List: answer}
		handler = handleReceipts70
	}
	encoded, err := rlp.EncodeToBytes(packet)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- handler(backend, decoder{encoded}, peer) }()
	select {
	case res := <-sink:
		res.Done <- nil
		stored, ok := res.Res.(*ReceiptsRLPResponse)
		if !ok || len(*stored) != 1 || !bytes.Equal((*stored)[0], disk) {
			t.Fatalf("storage receipt changed: %T", res.Res)
		}
		hashes, ok := res.Meta.([]common.Hash)
		if !ok || len(hashes) != 1 || hashes[0] != block.ReceiptHash() {
			t.Fatalf("wrong receipt root: %v", res.Meta)
		}
	case err := <-done:
		t.Fatalf("response rejected: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("receipt dispatch timeout")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestFramePartialReceiptBudget(t *testing.T) {
	const activation = uint64(1_000_000)
	cfg := *params.SyscoinChainConfig
	cfg.NEVMFramesBlock = new(big.Int).SetUint64(activation)
	p := &Peer{chainConfig: &cfg}
	r := &types.Receipt{CumulativeGasUsed: types.FrameMinGas}
	if err := r.SetFrameResults(common.Address{1}, []types.FrameReceipt{{Status: 1}}); err != nil {
		t.Fatal(err)
	}
	list := NewReceiptList(types.Receipts{r})
	for _, tt := range []struct {
		height, gas uint64
		ok          bool
	}{
		{activation - 1, types.FrameMinGas, false},
		{activation, types.FrameMinGas - 1, false},
		{activation, types.FrameMinGas, true},
	} {
		if _, err := p.validateBlockReceipts(list, 0, 0, tt.gas, tt.height, 0); (err == nil) != tt.ok {
			t.Fatalf("height %d gas %d: %v", tt.height, tt.gas, err)
		}
	}
	if err := r.SetFrameResults(common.Address{1}, []types.FrameReceipt{{Status: 1}, {Status: 1, Logs: []*types.Log{{Data: make([]byte, 5000)}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.validateBlockReceipts(NewReceiptList(types.Receipts{r}), 0, 0, types.FrameMinGas, activation, 0); err == nil {
		t.Fatal("unfunded nested log accepted into partial buffer")
	}
}

// frameFragmentRW records the protocol's actual continuation request, including
// the receipt offset. The dispatcher's completion channel synchronizes reads.
type frameFragmentRW struct {
	responseTestRW
	requests []GetReceiptsPacket70
}

func (rw *frameFragmentRW) WriteMsg(msg p2p.Msg) error {
	var q GetReceiptsPacket70
	if err := msg.Decode(&q); err != nil {
		return err
	}
	rw.requests = append(rw.requests, q)
	return nil
}

func TestFrameReceiptFragmentedDispatch(t *testing.T) {
	frame := &types.Receipt{CumulativeGasUsed: 80_000}
	if err := frame.SetFrameResults(testAddr, []types.FrameReceipt{
		{Status: types.ReceiptStatusSuccessful},
		{Status: types.ReceiptStatusSuccessful, Logs: []*types.Log{{Address: testAddr, Data: []byte{1, 2}}}},
	}); err != nil {
		t.Fatal(err)
	}
	all := types.Receipts{frame, {Type: types.DynamicFeeTxType, Status: 1, CumulativeGasUsed: 101_000}}
	disk := types.EncodeBlockReceiptLists([]types.Receipts{all})[0]
	root := types.DeriveSha(all, trie.NewStackTrie(nil))
	config := *params.SyscoinChainConfig
	config.NEVMFramesBlock = big.NewInt(1_000_000)
	for _, version := range []uint{ETH70, ETH71, ETH72} {
		t.Run(fmt.Sprintf("eth%d", version), func(t *testing.T) {
			rw := new(frameFragmentRW)
			peer := NewPeer(version, p2p.NewPeer(enode.ID{}, "test", nil), rw, nil, nil, &config)
			defer peer.Close()
			sink := make(chan *Response)
			req, err := peer.RequestReceipts([]common.Hash{{1}}, []uint64{1_000_000}, []uint64{101_000}, []uint64{0}, sink)
			if err != nil {
				t.Fatal(err)
			}
			defer req.Close()
			if len(rw.requests) != 1 || rw.requests[0].FirstBlockReceiptIndex != 0 {
				t.Fatalf("initial request: %+v", rw.requests)
			}
			fragment := func(items types.Receipts, more bool) decoder {
				packet := ReceiptsPacket70{RequestId: rw.requests[0].RequestId, LastBlockIncomplete: more}
				if err := packet.List.Append(NewReceiptList(items)); err != nil {
					t.Fatal(err)
				}
				return decoder{encodeFrameFixture(t, packet)}
			}
			if err := handleReceipts70(nil, fragment(all[:1], true), peer); err != nil {
				t.Fatal(err)
			}
			if len(rw.requests) != 2 || rw.requests[1].RequestId != rw.requests[0].RequestId || rw.requests[1].FirstBlockReceiptIndex != 1 {
				t.Fatalf("wrong continuation: %+v", rw.requests)
			}
			last := fragment(all[1:], false)
			done := make(chan error, 1)
			go func() { done <- handleReceipts70(nil, last, peer) }()
			select {
			case res := <-sink:
				res.Done <- nil
				saved, ok := res.Res.(*ReceiptsRLPResponse)
				if !ok || len(*saved) != 1 || !bytes.Equal((*saved)[0], disk) {
					t.Fatal("wrong mixed storage receipts")
				}
				hashes, ok := res.Meta.([]common.Hash)
				if !ok || len(hashes) != 1 || hashes[0] != root || res.Roundtrips != 2 {
					t.Fatalf("wrong reassembled root or roundtrip count: %v %d", hashes, res.Roundtrips)
				}
			case err := <-done:
				t.Fatalf("receipt not dispatched: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("receipt dispatch timeout")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if err := handleReceipts70(nil, last, peer); !errors.Is(err, tracker.ErrNoMatchingRequest) {
				t.Fatalf("duplicate final fragment: %v", err)
			}
		})
	}
}
