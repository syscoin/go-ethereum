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
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/p2p/tracker"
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
