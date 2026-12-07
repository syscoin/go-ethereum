// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto/podaproof"
	"github.com/ethereum/go-ethereum/rpc"
)

func verifyPublicationFile(ctx context.Context, client *rpc.Client, path string, at common.Hash, key []byte) (*podaproof.PublishedProof, error) {
	record, err := readPublication(path)
	if err != nil {
		return nil, err
	}
	p, err := record.Verify(key)
	if err != nil {
		return nil, err
	}
	if err := verifyPublicationPair(ctx, client, at, p); err != nil {
		return nil, err
	}
	return p, nil
}

func verifyPublicationPair(ctx context.Context, client *rpc.Client, at common.Hash, p *podaproof.PublishedProof) error {
	var header *struct {
		Hash        common.Hash     `json:"hash"`
		Number      *hexutil.Uint64 `json:"number"`
		TxRoot      common.Hash     `json:"transactionsRoot"`
		ReceiptRoot common.Hash     `json:"receiptsRoot"`
	}
	if err := client.CallContext(ctx, &header, "eth_getBlockByHash", p.NEVMHash, false); err != nil {
		return err
	}
	if header == nil || header.Number == nil || header.Hash != p.NEVMHash || header.TxRoot != p.TxRoot || header.ReceiptRoot != p.ReceiptRoot {
		return errors.New("published coinbase disagrees with NEVM header")
	}
	// 0x61 exposes only preceding paired heights. Its response uses the raw
	// Core header hash byte order. 0x63 cannot authenticate this block link.
	var height [8]byte
	binary.BigEndian.PutUint64(height[:], uint64(*header.Number))
	call := map[string]any{"to": common.BytesToAddress([]byte{0x61}), "input": hexutil.Bytes(height[:])}
	var pair hexutil.Bytes
	if err := client.CallContext(ctx, &pair, "eth_call", call, rpc.BlockNumberOrHashWithHash(at, true)); err != nil {
		return err
	}
	if !bytes.Equal(pair, p.CoreHash[:]) {
		return errors.New("Core publication not paired at the requested canonical execution view")
	}
	return nil
}

func readPublication(path string) (*podaproof.Publication, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The maximum leaf list is below 2 MiB. Allow room for hex-encoded transactions.
	const maxRecordSize = 8 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(f, maxRecordSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRecordSize {
		return nil, errors.New("oversized Core publication record")
	}
	var record podaproof.Publication
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, err
	}
	return &record, nil
}
