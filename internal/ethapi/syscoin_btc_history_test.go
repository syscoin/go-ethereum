// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package ethapi

import (
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/internal/ethapi/override"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
)

// SYSCOIN: return a value distinct from the test backend's live tip (9).
type checkpointBackend struct {
	*testBackend
	reads []common.Hash
	err   error
}

func (b *checkpointBackend) ReadBTCCheckpointLastIndexAt(_ context.Context, number uint64, block common.Hash) (uint64, error) {
	b.reads = append(b.reads, block)
	if b.chain.GetCanonicalHash(number) != block {
		return 0, errors.New("unexpected height or hash")
	}
	return 5, b.err
}

func (b *checkpointBackend) StateAndHeaderByNumberOrHash(ctx context.Context, selector rpc.BlockNumberOrHash) (*state.StateDB, *types.Header, error) {
	if n, ok := selector.Number(); ok && n == rpc.PendingBlockNumber {
		// The empty pending block has the same state as its parent.
		db, _, err := b.StateAndHeaderByNumber(ctx, rpc.LatestBlockNumber)
		return db, b.pending.Header(), err
	}
	if hash, ok := selector.Hash(); ok {
		return b.StateAndHeaderByNumber(ctx, rpc.BlockNumber(b.chain.GetHeaderByHash(hash).Number.Uint64()))
	}
	return b.testBackend.StateAndHeaderByNumberOrHash(ctx, selector)
}

func TestSyscoinBTCCheckpointCalls(t *testing.T) {
	config := *params.TestChainConfig
	config.NexusBlock = big.NewInt(0)
	b := &checkpointBackend{testBackend: newTestBackend(t, 3, &core.Genesis{Config: &config}, ethash.NewFaker(), nil)}
	defer b.chain.Stop()
	ctx := t.Context()
	target := common.HexToAddress("0x65")
	args := TransactionArgs{To: &target}
	overrideNumber := &override.BlockOverrides{Number: (*hexutil.Big)(big.NewInt(40))}
	for _, tc := range []struct {
		name     string
		selector rpc.BlockNumberOrHash
		want     uint64
	}{
		{"historical", rpc.BlockNumberOrHashWithNumber(1), 1},
		{"hash", rpc.BlockNumberOrHashWithHash(b.chain.GetCanonicalHash(2), true), 2},
		{"pending", rpc.BlockNumberOrHashWithNumber(rpc.PendingBlockNumber), 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected := tc.selector
			want := b.chain.GetCanonicalHash(tc.want)
			check := func(operation string) {
				t.Helper()
				if len(b.reads) == 0 {
					t.Fatalf("%s skipped checkpoint selection", operation)
				}
				for _, block := range b.reads {
					if block != want {
						t.Fatalf("%s selected %v, want %v", operation, block, want)
					}
				}
				b.reads = nil
			}
			out, err := DoCall(ctx, b, args, selected, nil, overrideNumber, 0, b.RPCGasCap())
			if err != nil || out.Failed() || new(big.Int).SetBytes(out.Return()).Uint64() != 5 {
				t.Fatalf("call: %v, %v", out, err)
			}
			check("call")
			if _, _, vmErr, err := AccessList(ctx, b, selected, args, nil); err != nil || vmErr != nil {
				t.Fatalf("access list: %v, %v", vmErr, err)
			}
			check("access list")
			if _, err := DoEstimateGas(ctx, b, args, selected, nil, overrideNumber, b.RPCGasCap()); err != nil {
				t.Fatal(err)
			}
			check("estimate")
			opts := simOpts{BlockStateCalls: []simBlock{{Calls: []TransactionArgs{args}}, {Calls: []TransactionArgs{args}}}}
			blocks, err := NewBlockChainAPI(b).SimulateV1(ctx, opts, &selected)
			if err != nil {
				t.Fatal(err)
			}
			if len(blocks) != 2 {
				t.Fatalf("got %d simulated blocks", len(blocks))
			}
			for _, block := range blocks {
				if len(block.Calls) != 1 || new(big.Int).SetBytes(block.Calls[0].ReturnValue).Uint64() != 5 {
					t.Fatalf("simulated calls: %v", block.Calls)
				}
			}
			check("simulation")
		})
	}
	// A genesis replay has no parent and cannot underflow to the tip.
	genesis := b.chain.Genesis().Header()
	if got := NewReplayChainContext(ctx, b).ReadBTCCheckpointLastIndexAt(genesis); got != 5 {
		t.Fatalf("genesis selected a different pairing: %d", got)
	}
	b.err = errors.New("stale branch")
	if got := NewChainContext(ctx, b).ReadBTCCheckpointLastIndexAt(b.chain.CurrentHeader()); got != 0 {
		t.Fatalf("stale read returned %d", got)
	}
	if got := NewReplayChainContext(ctx, b.testBackend).ReadBTCCheckpointLastIndexAt(genesis); got != 9 {
		t.Fatalf("legacy backend returned %d", got)
	}
}
