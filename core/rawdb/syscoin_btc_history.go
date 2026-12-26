// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package rawdb

import (
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"

	"github.com/ethereum/go-ethereum/ethdb"
)

// SYSCOIN: legacy carrier keys have decimal suffixes. Iteration order is
// lexical, so neither a prefix seek nor the last matching key gives the
// checkpoint visible at an arbitrary height.
func ReadBTCCheckpointHeights(ctx context.Context, db ethdb.Iteratee) ([]uint64, error) {
	it := db.NewIterator(blockNumToBtcCheckpointIndexPrefix, nil)
	defer it.Release()
	type carrier struct{ height, index uint64 }
	var rows []carrier
	for it.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		height, err := strconv.ParseUint(string(it.Key()[len(blockNumToBtcCheckpointIndexPrefix):]), 10, 64)
		if err != nil || len(it.Value()) != 8 {
			return nil, fmt.Errorf("invalid BTC checkpoint carrier %x", it.Key())
		}
		rows = append(rows, carrier{height, binary.BigEndian.Uint64(it.Value())})
	}
	if err := it.Error(); err != nil {
		return nil, err
	}
	heights := make([]uint64, len(rows))
	for _, r := range rows {
		if r.index == 0 || r.index > uint64(len(rows)) || r.height == 0 || heights[r.index-1] != 0 {
			return nil, fmt.Errorf("invalid BTC checkpoint index %d at height %d", r.index, r.height)
		}
		heights[r.index-1] = r.height
	}
	if !slices.IsSorted(heights) {
		return nil, fmt.Errorf("out-of-order BTC checkpoint carriers")
	}
	return heights, nil
}
