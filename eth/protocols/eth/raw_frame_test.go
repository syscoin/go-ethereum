// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// SYSCOIN: Frame receipt wire bounds.
package eth

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

func encodeFrameFixture(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := rlp.EncodeToBytes(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRawFrameReceiptMinimum(t *testing.T) {
	r := new(types.Receipt)
	payer := common.Address{1}
	outcomes := []types.FrameReceipt{{Status: types.ReceiptStatusSuccessful}}
	if err := r.SetFrameResults(payer, outcomes); err != nil {
		t.Fatal(err)
	}
	raw := encodeFrameFixture(t, []any{uint8(types.FrameTxType), uint64(0), payer, outcomes})
	if len(raw) != minFrameReceiptEncodedSize {
		t.Fatalf("minimal Frame wire receipt has %d bytes", len(raw))
	}
	list := NewReceiptList(types.Receipts{r})
	if !bytes.Equal(list.items.Content(), raw) {
		t.Fatal("noncanonical Frame wire fields")
	}
	if _, err := list.EncodeForStorage(); err != nil {
		t.Fatal(err)
	}
	if n, err := list.LogsSize(); err != nil || n != 0 {
		t.Fatalf("empty logs: %d, %v", n, err)
	}
	consensus, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	list.Derivable().EncodeIndex(0, &got)
	if !bytes.Equal(got.Bytes(), consensus) {
		t.Fatalf("wrong trie value: %x", got.Bytes())
	}

	maximal := make([]types.FrameReceipt, types.MaxFrameCount)
	maximal[0] = types.FrameReceipt{Status: 1, Logs: []*types.Log{{Address: payer, Topics: make([]common.Hash, 4)}}}
	var full ReceiptList
	full.items.AppendRaw(encodeFrameFixture(t, []any{uint8(types.FrameTxType), uint64(0), payer, maximal}))
	if _, err := full.EncodeForStorage(); err != nil {
		t.Fatalf("legal frame and topic limits rejected: %v", err)
	}
	invalid := map[string][]any{
		"empty":           {uint8(types.FrameTxType), uint64(0), payer, []types.FrameReceipt{}},
		"payer":           {uint8(types.FrameTxType), uint64(0), payer[:19], outcomes},
		"trailing":        {uint8(types.FrameTxType), uint64(0), payer, outcomes, uint64(0)},
		"legacy-shape":    {uint8(types.FrameTxType), uint64(1), uint64(21000), []*types.Log{}},
		"status":          {uint8(types.FrameTxType), uint64(0), payer, []types.FrameReceipt{{Status: 3}}},
		"skipped-gas":     {uint8(types.FrameTxType), uint64(0), payer, []types.FrameReceipt{{Status: types.FrameStatusSkipped, GasUsed: types.FrameGasUsed{Execution: 1}}}},
		"failed-state":    {uint8(types.FrameTxType), uint64(0), payer, []types.FrameReceipt{{GasUsed: types.FrameGasUsed{State: 1}}}},
		"failed-logs":     {uint8(types.FrameTxType), uint64(0), payer, []types.FrameReceipt{{Logs: []*types.Log{{Address: payer}}}}},
		"too-many-frames": {uint8(types.FrameTxType), uint64(0), payer, make([]types.FrameReceipt, types.MaxFrameCount+1)},
		"too-many-topics": {uint8(types.FrameTxType), uint64(0), payer, []types.FrameReceipt{{Status: 1, Logs: []*types.Log{{Topics: make([]common.Hash, 5)}}}}},
		"truncated-gas":   {uint8(types.FrameTxType), uint64(0), payer, []any{[]any{uint64(1), []uint64{1}, []any{}}}},
	}
	for name, fields := range invalid {
		t.Run(name, func(t *testing.T) {
			var block ReceiptList
			block.items.AppendRaw(encodeFrameFixture(t, fields))
			if _, err := block.LogsSize(); err == nil {
				t.Fatal("invalid Frame fields eligible for buffering")
			}
			if _, err := block.EncodeForStorage(); err == nil {
				t.Fatal("stored invalid Frame receipt")
			}
		})
	}
}

func TestFrameReceiptStorageAndFragments(t *testing.T) {
	log1 := &types.Log{Address: common.Address{1}, Topics: []common.Hash{{2}}, Data: []byte{1, 2}}
	log2 := &types.Log{Address: common.Address{3}, Data: bytes.Repeat([]byte{4}, 256)}
	r := &types.Receipt{CumulativeGasUsed: 65000}
	if err := r.SetFrameResults(common.Address{1}, []types.FrameReceipt{
		{Status: 1, Logs: []*types.Log{log1}},
		{Status: 1, GasUsed: types.FrameGasUsed{Execution: 12, State: 3}, Logs: []*types.Log{log2}},
		{Status: 0, GasUsed: types.FrameGasUsed{Execution: 1}},
		{Status: types.FrameStatusSkipped},
	}); err != nil {
		t.Fatal(err)
	}
	legacy := &types.Receipt{Status: 1, CumulativeGasUsed: 86000}
	receipts := types.Receipts{r, legacy}
	storage := types.EncodeBlockReceiptLists([]types.Receipts{receipts})[0]
	envelope := &types.FrameTx{ChainID: common.Big1, Sender: common.Address{1}, MaxFee: big.NewInt(1_000_000), Frames: []types.Frame{
		{Mode: types.FrameModeVerify, Flags: types.FrameApprovePayment | types.FrameApproveExecution, ExecutionGas: 50000},
		{Mode: types.FrameModeSender, ExecutionGas: 50000, StateGas: 3},
		{Mode: types.FrameModeSender, Flags: types.FrameAtomicBatch, ExecutionGas: 50000},
		{Mode: types.FrameModeSender, ExecutionGas: 50000},
	}}
	body := encodeFrameFixture(t, &types.Body{Transactions: types.Transactions{
		types.NewTx(envelope), types.NewTx(&types.LegacyTx{}),
	}})
	different := types.NewTx(envelope).FrameTx()
	different.Frames[1].StateGas = 2
	mismatch := encodeFrameFixture(t, &types.Body{Transactions: types.Transactions{
		types.NewTx(different), types.NewTx(&types.LegacyTx{}),
	}})
	if _, _, err := blockReceiptsToNetwork(storage, mismatch, receiptQueryParams{}); err == nil {
		t.Fatal("served Frame state gas above signed limit")
	}
	first := NewReceiptList(receipts[:1])
	logSize, err := first.LogsSize()
	if want := len(encodeFrameFixture(t, log1)) + len(encodeFrameFixture(t, log2)); err != nil || logSize != uint64(want) {
		t.Fatalf("log bytes %d, want %d: %v", logSize, want, err)
	}
	part, more, err := blockReceiptsToNetwork(storage, body, receiptQueryParams{sizeLimit: uint64(len(first.items.Content()))})
	if err != nil || !more || !bytes.Equal(part, first.items.Bytes()) {
		t.Fatalf("first fragment: more %t, error %v", more, err)
	}
	second, more, err := blockReceiptsToNetwork(storage, body, receiptQueryParams{firstIndex: 1})
	if err != nil || more {
		t.Fatalf("second fragment: more %t, error %v", more, err)
	}
	var a, b ReceiptList
	if err := rlp.DecodeBytes(part, &a); err != nil {
		t.Fatal(err)
	}
	if err := rlp.DecodeBytes(second, &b); err != nil {
		t.Fatal(err)
	}
	a.Append(&b)
	if got, err := a.EncodeForStorage(); err != nil || !bytes.Equal(got, storage) {
		t.Fatalf("partition changed on reassembly: %v", err)
	}
	if got := types.DeriveSha(a.Derivable(), trie.NewStackTrie(nil)); got != types.DeriveSha(receipts, trie.NewStackTrie(nil)) {
		t.Fatal("receipt root changed on reassembly")
	}
	// Neither an ordinary tx attached to a Frame partition nor the reverse is valid.
	wrongBody := encodeFrameFixture(t, &types.Body{Transactions: types.Transactions{types.NewTx(&types.LegacyTx{})}})
	if _, _, err := blockReceiptsToNetwork(storage, wrongBody, receiptQueryParams{}); err == nil {
		t.Fatal("ordinary tx served Frame storage")
	}
	nonFrameStorage := types.EncodeBlockReceiptLists([]types.Receipts{{legacy}})[0]
	if _, _, err := blockReceiptsToNetwork(nonFrameStorage, body, receiptQueryParams{}); err == nil {
		t.Fatal("Frame tx served ordinary storage")
	}
}
