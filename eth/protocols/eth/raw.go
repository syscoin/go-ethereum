// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// SYSCOIN: Bounded peer-response decoding and validation.
package eth

import (
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
)

// SYSCOIN: Check all parallel lengths before expanding either list. A small
// types field must not authorize a large allocation for the sizes or hashes.
func decodeAnnouncements(s *rlp.Stream, mask *types.CustodyBitmap) (NewPooledTransactionHashesPacket71, error) {
	var (
		ann    NewPooledTransactionHashesPacket71
		sizes  rlp.RawList[uint32]
		hashes rlp.RawList[common.Hash]
	)
	if _, err := s.List(); err != nil {
		return ann, err
	}
	txTypes, err := s.Bytes()
	if err != nil {
		return ann, err
	}
	if len(txTypes) > maxTransactionAnnouncements {
		return ann, fmt.Errorf("too many transaction announcements: %d", len(txTypes))
	}
	if err := s.Decode(&sizes); err != nil {
		return ann, err
	}
	if err := s.Decode(&hashes); err != nil {
		return ann, err
	}
	if mask != nil {
		if err := s.Decode(mask); err != nil {
			return ann, err
		}
	}
	if err := s.ListEnd(); err != nil {
		return ann, err
	}
	if sizes.Len() != len(txTypes) || hashes.Len() != len(txTypes) {
		return ann, fmt.Errorf("inconsistent transaction announcement counts: %d, %d, %d", len(txTypes), sizes.Len(), hashes.Len())
	}
	ann.Types = txTypes
	ann.Sizes, err = sizes.Items()
	if err != nil {
		return ann, err
	}
	ann.Hashes, err = hashes.Items()
	return ann, err
}

func (p *NewPooledTransactionHashesPacket71) DecodeRLP(s *rlp.Stream) error {
	ann, err := decodeAnnouncements(s, nil)
	if err == nil {
		*p = ann
	}
	return err
}

func (p *NewPooledTransactionHashesPacket72) DecodeRLP(s *rlp.Stream) error {
	var mask types.CustodyBitmap
	ann, err := decodeAnnouncements(s, &mask)
	if err == nil {
		*p = NewPooledTransactionHashesPacket72{Types: ann.Types, Sizes: ann.Sizes, Hashes: ann.Hashes, Mask: mask}
	}
	return err
}
