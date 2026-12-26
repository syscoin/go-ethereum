// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Frame-specific checks around the generated receipt codec.

package types

import (
	"errors"
	"math"

	"github.com/ethereum/go-ethereum/common/hexutil"
)

// The JSON type must fit before conversion. A truncated quantity could be
// mistaken for a frame receipt.
type receiptTypeJSON uint8

func (t receiptTypeJSON) MarshalText() ([]byte, error) {
	return hexutil.Uint64(t).MarshalText()
}

func (t *receiptTypeJSON) UnmarshalJSON(data []byte) error {
	var n hexutil.Uint64
	if err := n.UnmarshalJSON(data); err != nil {
		return err
	}
	if n > math.MaxUint8 {
		return errors.New("invalid receipt type")
	}
	*t = receiptTypeJSON(n)
	return nil
}

func (r Receipt) MarshalJSON() ([]byte, error) {
	return receiptJSON(r).MarshalJSON()
}

func (r *Receipt) UnmarshalJSON(input []byte) error {
	// Status is optional on pre-Byzantium receipts but required, even on
	// failure, for a frame transaction.
	out := Receipt{Status: math.MaxUint64}
	if err := (*receiptJSON)(&out).UnmarshalJSON(input); err != nil {
		return err
	}
	if out.Type == FrameTxType {
		if err := out.checkFrameProjection(true); err != nil {
			return err
		}
		bloom := out.Bloom
		if err := out.SetFrameResults(*out.Payer, out.FrameReceipts); err != nil {
			return err
		}
		if bloom != out.Bloom {
			return errors.New("frame receipt bloom mismatch")
		}
	} else {
		if out.Payer != nil || out.FrameReceipts != nil || out.FrameFeePaid != nil {
			return errors.New("unexpected frame receipt fields")
		}
		if out.Status == math.MaxUint64 {
			out.Status = 0
		}
	}
	*r = out
	return nil
}
