// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rpc"
)

// The double checks the transport contract. The actual release proof is also
// exercised separately against the deployed Solidity verifier.
type proofEthAPI struct {
	at               common.Hash
	wrap             common.Address
	wire, code, mark []byte
}

func (s *proofEthAPI) ChainId() *hexutil.Big { return (*hexutil.Big)(big.NewInt(31337)) }
func (s *proofEthAPI) matches(addr common.Address, at rpc.BlockNumberOrHash) bool {
	return addr == s.wrap && at.BlockHash != nil && *at.BlockHash == s.at && at.BlockNumber == nil && at.RequireCanonical
}
func (s *proofEthAPI) GetCode(_ context.Context, addr common.Address, at rpc.BlockNumberOrHash) (hexutil.Bytes, error) {
	if !s.matches(addr, at) {
		return nil, errors.New("unexpected historical code lookup")
	}
	return s.code, nil
}
func (s *proofEthAPI) Call(_ context.Context, call struct {
	To    common.Address
	Input hexutil.Bytes
}, at rpc.BlockNumberOrHash) (hexutil.Bytes, error) {
	if !s.matches(call.To, at) || !bytes.Equal(call.Input, s.wire) {
		return nil, errors.New("unexpected verifier call")
	}
	return s.mark, nil
}

func TestVerifyPodaWire(t *testing.T) {
	batch := common.HexToHash("0x101")
	block := common.HexToHash("0x201")
	code := []byte{0x00}
	profile := podaVerifierProfile{ChainID: (*hexutil.Big)(big.NewInt(31337)), Wrap: common.HexToAddress("0x01"), WrapCodeHash: crypto.Keccak256Hash(code), Recursion: common.HexToHash("0x301")}
	mark := append(bytes.Clone(batch[:]), profile.Recursion[:]...)
	for _, tc := range []struct {
		name         string
		code, mark   []byte
		block, batch common.Hash
		chain        int64
		wantOK       bool
	}{
		{"exact", code, mark, block, batch, 31337, true},
		{"wrong runtime", []byte{0x01}, mark, block, batch, 31337, false},
		{"missing runtime", nil, mark, block, batch, 31337, false},
		{"wrong block", code, mark, common.HexToHash("0x202"), batch, 31337, false},
		{"wrong chain", code, mark, block, batch, 57570, false},
		{"wrong low statement bit", code, mark, block, common.HexToHash("0x100"), 31337, false},
		{"wrong recursion", code, append(bytes.Clone(batch[:]), make([]byte, 32)...), block, batch, 31337, false},
		{"short return", code, batch[:], block, batch, 31337, false},
		{"trailing bytes", code, append(bytes.Clone(mark), 0), block, batch, 31337, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := rpc.NewServer()
			defer server.Stop()
			wire := []byte{0, 1, 2}
			if err := server.RegisterName("eth", &proofEthAPI{at: block, wrap: profile.Wrap, wire: wire, code: tc.code, mark: tc.mark}); err != nil {
				t.Fatal(err)
			}
			client := rpc.DialInProc(server)
			defer client.Close()
			trust := profile
			trust.ChainID = (*hexutil.Big)(big.NewInt(tc.chain))
			err := verifyPodaWire(context.Background(), client, trust, tc.block, tc.batch, wire)
			if (err == nil) != tc.wantOK {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}
