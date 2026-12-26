// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// SYSCOIN: Frame receipts in ETH/69 and later.
package eth

import (
	"bytes"
	"errors"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
)

// Frame receipts on the wire are [6, cumulativeGas, payer, outcomes]. The
// receipt trie uses 0x06 || rlp([cumulativeGas, payer, outcomes]). Neither
// format exposes the compact database partition or a derived bloom.
const minFrameReceiptEncodedSize = 1 + 1 + 1 + 21 + 1 + 6

var errFrameReceipt = errors.New("invalid Frame receipt")

// frameReceiptFields returns the RLP payload fields without the type or list
// prefix. Use the core codec to keep all payer and log projection checks.
func frameReceiptFields(receipt *types.Receipt, rawTx rlp.RawValue) ([]byte, error) {
	var tx types.Transaction
	if err := rlp.DecodeBytes(rawTx, &tx); err != nil {
		return nil, err
	}
	if err := receipt.ValidateFrameResults(&tx); err != nil {
		return nil, err
	}
	raw, err := receipt.MarshalBinary()
	if err != nil {
		return nil, err
	}
	content, _, err := rlp.SplitList(raw[1:])
	return content, err
}

func writeFrameTrieValue(dst *bytes.Buffer, fields []byte) {
	dst.WriteByte(types.FrameTxType)
	w := rlp.NewEncoderBuffer(dst)
	list := w.List()
	w.Write(fields)
	w.ListEnd(list)
	w.Flush()
}

// frameLogsSize preflights the nested lists without allocating per-log objects.
// A partial reply must be charged for every frame's logs before buffering.
func frameLogsSize(fields []byte) (uint64, error) {
	if len(fields) < minFrameReceiptEncodedSize-2 {
		return 0, errFrameReceipt
	}
	_, rest, err := rlp.SplitUint64(fields)
	if err != nil {
		return 0, errFrameReceipt
	}
	payer, rest, err := rlp.SplitString(rest)
	if err != nil || len(payer) != common.AddressLength {
		return 0, errFrameReceipt
	}
	outcomes, tail, err := rlp.SplitList(rest)
	if err != nil || len(tail) != 0 || len(outcomes) == 0 {
		return 0, errFrameReceipt
	}
	var size uint64
	for n := 0; len(outcomes) > 0; n++ {
		if n >= types.MaxFrameCount {
			return 0, errFrameReceipt
		}
		var frame []byte
		frame, outcomes, err = rlp.SplitList(outcomes)
		if err != nil {
			return 0, errFrameReceipt
		}
		status, frame, err := rlp.SplitUint64(frame)
		if err != nil || status > types.FrameStatusSkipped {
			return 0, errFrameReceipt
		}
		gas, frame, err := rlp.SplitList(frame)
		if err != nil {
			return 0, errFrameReceipt
		}
		execution, gas, err := rlp.SplitUint64(gas)
		if err != nil || status == types.FrameStatusSkipped && execution != 0 {
			return 0, errFrameReceipt
		}
		state, gas, err := rlp.SplitUint64(gas)
		if err != nil || len(gas) != 0 {
			return 0, errFrameReceipt
		}
		logs, rest, err := rlp.SplitList(frame)
		if err != nil || len(rest) != 0 || status != types.ReceiptStatusSuccessful && (state != 0 || len(logs) != 0) {
			return 0, errFrameReceipt
		}
		size += uint64(len(logs))
		for len(logs) > 0 {
			var log []byte
			log, logs, err = rlp.SplitList(logs)
			if err != nil {
				return 0, errFrameReceipt
			}
			address, log, err := rlp.SplitString(log)
			if err != nil || len(address) != common.AddressLength {
				return 0, errFrameReceipt
			}
			topics, log, err := rlp.SplitList(log)
			if err != nil {
				return 0, errFrameReceipt
			}
			for i := 0; len(topics) > 0; i++ {
				var topic []byte
				topic, topics, err = rlp.SplitString(topics)
				if i >= 4 || err != nil || len(topic) != common.HashLength {
					return 0, errFrameReceipt
				}
			}
			if _, tail, err := rlp.SplitString(log); err != nil || len(tail) != 0 {
				return 0, errFrameReceipt
			}
		}
	}
	return size, nil
}

func storeFrameReceipt(w rlp.EncoderBuffer, fields []byte) error {
	if _, err := frameLogsSize(fields); err != nil {
		return err
	}
	var raw bytes.Buffer
	writeFrameTrieValue(&raw, fields)
	var receipt types.Receipt
	if err := receipt.UnmarshalBinary(raw.Bytes()); err != nil {
		return err
	}
	return (*types.ReceiptForStorage)(&receipt).EncodeRLP(w)
}
