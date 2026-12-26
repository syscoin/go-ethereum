// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package core

import (
	"context"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
)

// SYSCOIN: executionStorageError identifies a local failure that prevents us
// from deciding whether the block is valid.
type executionStorageError struct{ error }

func (e *executionStorageError) Unwrap() error { return e.error }

// executionChainContext records the first failed execution read outside the
// StateDB. It belongs to one Process call, including system calls and rewards;
// it must never be shared with prefetchers or other block executions.
type executionChainContext struct {
	*HeaderChain
	err error
}

// BlockBuildChainContext records metadata failures while constructing a
// template, just as executionChainContext does when importing a block.
type BlockBuildChainContext struct {
	*executionChainContext
	readContext context.Context
}

func NewBlockBuildChainContext(chain *BlockChain) *BlockBuildChainContext {
	return &BlockBuildChainContext{&executionChainContext{HeaderChain: chain.hc}, context.Background()}
}

func (c *BlockBuildChainContext) Error() error { return c.err }

// BindTraceContext lets transaction replay interrupt a history walk without
// changing the metadata and header checks used during block execution.
func (c *BlockBuildChainContext) BindTraceContext(ctx context.Context) func() {
	previous := c.readContext
	c.readContext = ctx
	return func() { c.readContext = previous }
}

func (c *BlockBuildChainContext) NEVMAddressChanges(header *types.Header) map[common.Address][]byte {
	return c.nevmAddressChanges(c.readContext, header)
}

func (c *executionChainContext) fail(err error) {
	if c.err == nil && err != nil {
		c.err = &executionStorageError{fmt.Errorf("execution chain read: %w", err)}
	}
}

func (c *executionChainContext) GetHeader(hash common.Hash, number uint64) *types.Header {
	header := c.HeaderChain.GetHeader(hash, number)
	if header == nil || header.Hash() != hash || header.Number.Uint64() != number {
		c.fail(fmt.Errorf("missing or inconsistent execution header %d (%s)", number, hash))
		return nil
	}
	return header
}

func (c *executionChainContext) ReadSYSHash(number uint64) []byte {
	data, ok := c.SYSHashCache.Get(number)
	if !ok {
		var err error
		data, err = rawdb.ReadSYSHashWithError(c.chainDb, number)
		c.fail(err)
	}
	// Genesis and pre-activation heights legitimately have no external pair.
	if number != 0 && c.Config().IsSyscoin(new(big.Int).SetUint64(number)) && len(data) != common.HashLength {
		c.fail(fmt.Errorf("missing Syscoin pair at height %d", number))
	}
	return data
}

func (c *executionChainContext) GetNEVMAddress(addr common.Address) []byte {
	if data, ok := c.NEVMAddressCache.Get(addr); ok {
		return data
	}
	data, err := rawdb.GetNEVMAddressWithError(c.chainDb, addr)
	c.fail(err)
	return data
}

func (c *executionChainContext) BTCCheckpointIndex(hash common.Hash) uint64 {
	if hash == (common.Hash{}) {
		return 0
	}
	if index, ok := c.BTCCheckpointIndexCache.Get(hash); ok {
		return index
	}
	index, err := rawdb.ReadBTCCheckpointIndexWithError(c.chainDb, hash)
	c.fail(err)
	if index > c.ReadBTCCheckpointLastIndex() {
		c.fail(fmt.Errorf("BTC checkpoint index %d exceeds current last index", index))
	}
	return index
}

func (c *executionChainContext) ReadBTCCheckpointHashByIndex(index uint64) []byte {
	if index == 0 || index > c.ReadBTCCheckpointLastIndex() {
		return nil
	}
	data, err := rawdb.ReadBTCCheckpointHashWithError(c.chainDb, index)
	c.fail(err)
	if len(data) != common.HashLength {
		c.fail(fmt.Errorf("missing BTC checkpoint hash at index %d", index))
	}
	return data
}

// SYSCOIN: never substitute a missing historical read for a valid zero.
func (c *executionChainContext) ReadBTCCheckpointLastIndexAt(header *types.Header) uint64 {
	if header.Number.Sign() == 0 {
		return 0
	}
	if head := c.CurrentHeader(); head == nil || header.Number.Cmp(head.Number) > 0 {
		return c.ReadBTCCheckpointLastIndex()
	}
	index, err := c.btcCheckpointLimit(context.Background(), header.Number.Uint64()-1, header.ParentHash)
	c.fail(err)
	return index
}

func (c *executionChainContext) ReadBTCCheckpointLastIndex() uint64 {
	index, err := rawdb.ReadBTCCheckpointLastIndexWithError(c.chainDb)
	c.fail(err)
	if index != c.BTCCheckpointLastIndex.Load() {
		c.fail(fmt.Errorf("inconsistent BTC checkpoint last index %d", index))
	}
	return index
}

func (c *executionChainContext) ReadDataHash(hash common.Hash) []byte {
	data, err := rawdb.ReadDataHashWithError(c.chainDb, hash)
	c.fail(err)
	return data
}

// The Core pair for this block is published after execution. During replay
// the live index may already include this block and later publications.
func (c *executionChainContext) NEVMAddressChanges(header *types.Header) map[common.Address][]byte {
	return c.nevmAddressChanges(context.Background(), header)
}

func (c *executionChainContext) nevmAddressChanges(ctx context.Context, header *types.Header) map[common.Address][]byte {
	if header.Number.Sign() == 0 {
		return nil
	}
	changes, err := rawdb.ReadNEVMAddressChanges(ctx, c.chainDb, c.CurrentHeader(), header.Number.Uint64()-1, header.ParentHash)
	c.fail(err)
	return changes
}

func (c *executionChainContext) ReadDataHashAt(header *types.Header, hash common.Hash) []byte {
	if header.Number.Sign() == 0 {
		return nil
	}
	data, err := rawdb.ReadDataHashAt(c.chainDb, header.Number.Uint64()-1, header.ParentHash, hash)
	c.fail(err)
	return data
}

func (c *executionChainContext) ReadProofHashAt(header *types.Header, hash common.Hash) []byte {
	if header.Number.Sign() == 0 {
		return nil
	}
	data, err := rawdb.ReadProofHashAt(c.chainDb, header.Number.Uint64()-1, header.ParentHash, hash)
	c.fail(err)
	return data
}
