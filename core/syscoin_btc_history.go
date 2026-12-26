// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package core

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
)

// SYSCOIN: checkpoint indexes are contiguous but their carrier heights are
// sparse. Keep one height per checkpoint for historical reads without
// changing the on-disk format or walking empty blocks for each EVM call.
type btcCheckpointHistory struct {
	mu      sync.Mutex
	heights []uint64
}

func (h *btcCheckpointHistory) publish(db ethdb.KeyValueWriter, number, index uint64) {
	update := func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.heights == nil {
			return
		}
		if index == uint64(len(h.heights))+1 && (len(h.heights) == 0 || number > h.heights[len(h.heights)-1]) {
			h.heights = append(h.heights, number)
		} else if index == 0 && len(h.heights) > 0 && h.heights[len(h.heights)-1] == number {
			h.heights = h.heights[:len(h.heights)-1]
		} else {
			// A concurrent initial scan may have already observed the new batch.
			h.heights = nil
		}
	}
	if batch, ok := db.(*syscoinCacheBatch); ok {
		batch.addPostCommit(update)
	} else {
		update()
	}
}

func (hc *HeaderChain) btcCheckpointLimit(ctx context.Context, number uint64, block common.Hash) (uint64, error) {
	canonical, err := rawdb.ReadCanonicalHashWithError(hc.chainDb, number)
	if err != nil {
		return 0, err
	}
	if block == (common.Hash{}) || canonical != block {
		return 0, fmt.Errorf("noncanonical BTC checkpoint query at block %d", number)
	}
	h := &hc.btcHistory
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.heights == nil {
		heights, err := rawdb.ReadBTCCheckpointHeights(ctx, hc.chainDb)
		if err != nil {
			return 0, err
		}
		h.heights = heights
	}
	last, err := rawdb.ReadBTCCheckpointLastIndexWithError(hc.chainDb)
	if err != nil {
		return 0, err
	}
	if uint64(len(h.heights)) != last || last != hc.ReadBTCCheckpointLastIndex() {
		h.heights = nil
		return 0, fmt.Errorf("inconsistent BTC checkpoint history at block %d", number)
	}
	return uint64(sort.Search(len(h.heights), func(i int) bool { return h.heights[i] > number })), nil
}

// BTCCheckpointLimit includes the selected block's committed Core metadata.
func (bc *BlockChain) BTCCheckpointLimit(ctx context.Context, number uint64, block common.Hash) (uint64, error) {
	return bc.hc.btcCheckpointLimit(ctx, number, block)
}

// ReadBTCCheckpointLastIndexAt replays transactions against the parent.
// Import and template construction already see the unpublished parent view.
func (hc *HeaderChain) ReadBTCCheckpointLastIndexAt(header *types.Header) uint64 {
	if header.Number.Sign() == 0 {
		return 0
	}
	if head := hc.CurrentHeader(); head == nil || header.Number.Cmp(head.Number) > 0 {
		return hc.ReadBTCCheckpointLastIndex()
	}
	index, _ := hc.btcCheckpointLimit(context.Background(), header.Number.Uint64()-1, header.ParentHash)
	return index
}

func (bc *BlockChain) ReadBTCCheckpointLastIndexAt(header *types.Header) uint64 {
	return bc.hc.ReadBTCCheckpointLastIndexAt(header)
}
