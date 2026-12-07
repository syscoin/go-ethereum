// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto/podaproof"
	"github.com/ethereum/go-ethereum/rpc"
)

type pairedPublicationAPI struct {
	proof       *podaproof.PublishedProof
	view        common.Hash
	pair        []byte
	receiptRoot common.Hash
}

func (p *pairedPublicationAPI) GetBlockByHash(hash common.Hash, full bool) (map[string]any, error) {
	if hash != p.proof.NEVMHash || full {
		return nil, errors.New("wrong header request")
	}
	return map[string]any{"hash": hash, "number": "0x44f", "transactionsRoot": p.proof.TxRoot, "receiptsRoot": p.receiptRoot}, nil
}
func (p *pairedPublicationAPI) Call(_ context.Context, call struct {
	To    common.Address
	Input hexutil.Bytes
}, at rpc.BlockNumberOrHash) (hexutil.Bytes, error) {
	if call.To != common.BytesToAddress([]byte{0x61}) || !bytes.Equal(call.Input, []byte{0, 0, 0, 0, 0, 0, 4, 0x4f}) || at.BlockHash == nil || *at.BlockHash != p.view || !at.RequireCanonical {
		return nil, errors.New("wrong pair lookup")
	}
	return p.pair, nil
}
func TestCanonicalPodaPublication(t *testing.T) {
	proof := &podaproof.PublishedProof{NEVMHash: common.HexToHash("0x81"), TxRoot: common.HexToHash("0x82"), ReceiptRoot: common.HexToHash("0x83")}
	proof.CoreHash[0] = 0xb7
	view := common.HexToHash("0x84")
	for _, tc := range []struct {
		name        string
		pair        []byte
		receiptRoot common.Hash
		wantOK      bool
	}{
		{"canonical pair", proof.CoreHash[:], proof.ReceiptRoot, true},
		{"replaced Core block", make([]byte, 32), proof.ReceiptRoot, false},
		{"missing historical pair", nil, proof.ReceiptRoot, false},
		{"different NEVM receipts", proof.CoreHash[:], common.HexToHash("0x99"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := rpc.NewServer()
			defer srv.Stop()
			if err := srv.RegisterName("eth", &pairedPublicationAPI{proof, view, tc.pair, tc.receiptRoot}); err != nil {
				t.Fatal(err)
			}
			client := rpc.DialInProc(srv)
			defer client.Close()
			err := verifyPublicationPair(context.Background(), client, view, proof)
			if (err == nil) != tc.wantOK {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}
