// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

package types

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

type frameLimitsJSON struct {
	Execution *hexutil.Uint64 `json:"execution"`
	State     *hexutil.Uint64 `json:"state"`
}

type frameJSON struct {
	Mode   *hexutil.Uint64 `json:"mode"`
	Flags  *hexutil.Uint64 `json:"flags"`
	Target *common.Address `json:"target"`
	Limits frameLimitsJSON `json:"limits"`
	Value  *hexutil.Big    `json:"value"`
	Data   *hexutil.Bytes  `json:"data"`
}

// SYSCOIN: MarshalJSON uses the same nested gas limits as the zkSYS Frame RPC.
func (f Frame) MarshalJSON() ([]byte, error) {
	mode, flags := hexutil.Uint64(f.Mode), hexutil.Uint64(f.Flags)
	return json.Marshal(frameJSON{
		Mode: &mode, Flags: &flags, Target: f.Target,
		Limits: frameLimitsJSON{(*hexutil.Uint64)(&f.ExecutionGas), (*hexutil.Uint64)(&f.StateGas)},
		Value:  (*hexutil.Big)(frameInt(f.Value)), Data: (*hexutil.Bytes)(&f.Data),
	})
}

func (f *Frame) UnmarshalJSON(input []byte) error {
	var v frameJSON
	if err := json.Unmarshal(input, &v); err != nil {
		return err
	}
	if v.Mode == nil || *v.Mode > math.MaxUint8 || v.Flags == nil || *v.Flags > math.MaxUint8 ||
		v.Limits.Execution == nil || v.Limits.State == nil || v.Value == nil || v.Data == nil {
		return errFrameWire
	}
	*f = Frame{Mode: uint8(*v.Mode), Flags: uint8(*v.Flags), Target: v.Target,
		ExecutionGas: uint64(*v.Limits.Execution), StateGas: uint64(*v.Limits.State),
		Value: (*big.Int)(v.Value), Data: *v.Data}
	return nil
}

func (tx FrameTx) MarshalJSON() ([]byte, error) { return json.Marshal(NewTx(&tx)) }

func (tx *FrameTx) UnmarshalJSON(input []byte) error {
	var decoded Transaction
	if err := json.Unmarshal(input, &decoded); err != nil {
		return err
	}
	f, ok := decoded.inner.(*FrameTx)
	if !ok {
		return ErrTxTypeNotSupported
	}
	*tx = *f
	return nil
}

func decodeFrameJSON(v *txJSON) (*FrameTx, error) {
	if v.FrameProfile != "eip8141" || v.ChainID == nil || v.Nonce == nil || v.Sender == nil ||
		v.MaxTotalFee == nil || v.MaxPriorityFeePerGas == nil {
		return nil, errFrameWire
	}
	if len(v.NonceKeys) != 0 || len(v.BlobVersionedHashes) != 0 || len(v.Blobs) != 0 ||
		len(v.Commitments) != 0 || len(v.Proofs) != 0 || v.MaxFeePerBlobGas != nil ||
		v.AccessList != nil || len(v.AuthorizationList) != 0 || v.YParity != nil ||
		v.To != nil || (v.Input != nil && len(*v.Input) != 0) || (v.From != nil && *v.From != *v.Sender) {
		return nil, errFrameWire
	}
	// Some RPCTransaction producers always include zero-valued legacy fields.
	for _, n := range []*hexutil.Big{v.V, v.R, v.S} {
		if n != nil && n.ToInt().Sign() != 0 {
			return nil, errFrameWire
		}
	}
	f := &FrameTx{ChainID: v.ChainID.ToInt(), Nonce: uint64(*v.Nonce), Sender: *v.Sender, Frames: v.Frames,
		MaxFee: v.MaxTotalFee.ToInt(), Tip: v.MaxPriorityFeePerGas.ToInt()}
	_, _, limit, err := f.GasLimits()
	if err != nil {
		return nil, err
	}
	f.gasLimit = limit
	if v.Value != nil && v.Value.ToInt().Cmp(f.value()) != 0 {
		return nil, errors.New("inconsistent Frame value projection")
	}
	if (v.Gas != nil && uint64(*v.Gas) != limit) || (v.MaxFeePerGas != nil && v.MaxFeePerGas.ToInt().Cmp(f.gasFeeCap()) != 0) {
		return nil, errors.New("inconsistent Frame gas projection")
	}
	if v.Raw != nil {
		raw, err := NewTx(f).MarshalBinary()
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(raw, v.Raw) {
			return nil, errors.New("Frame JSON does not match raw transaction")
		}
	}
	if v.Hash != nil && *v.Hash != f.transactionID() {
		return nil, errors.New("Frame JSON does not match transaction ID")
	}
	return f, nil
}
