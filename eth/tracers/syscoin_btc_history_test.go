// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package tracers

import (
	"context"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/internal/ethapi"
	"github.com/ethereum/go-ethereum/internal/ethapi/override"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
)

type checkpointBackend struct {
	*testBackend
	height uint64
	block  common.Hash
}

func (b *checkpointBackend) ReadBTCCheckpointLastIndexAt(_ context.Context, number uint64, block common.Hash) (uint64, error) {
	b.height, b.block = number, block
	return 5, nil
}

// SYSCOIN: a synthetic child for BLOCKHASH cannot advance the checkpoint view.
func TestSyscoinBTCCheckpointTraceCall(t *testing.T) {
	config := *params.TestChainConfig
	config.NexusBlock = big.NewInt(0)
	target := common.HexToAddress("0x65")
	account := newAccounts(1)[0]
	genesis := &core.Genesis{
		Config: &config,
		Alloc:  types.GenesisAlloc{account.addr: {Balance: big.NewInt(params.Ether)}},
	}
	// BlockGen needs a chain context to execute the checkpoint precompile.
	source := newTestBackend(t, 0, genesis, nil)
	defer source.teardown()
	b := &checkpointBackend{testBackend: newTestBackend(t, 3, genesis, func(i int, gen *core.BlockGen) {
		if i == 1 {
			gen.AddTxWithChain(source.chain, types.MustSignNewTx(account.key, types.HomesteadSigner{}, &types.LegacyTx{
				To: &target, Gas: 100_000, GasPrice: gen.BaseFee(),
			}))
		}
	})}
	defer b.teardown()
	api := NewAPI(b)
	if _, err := api.TraceBlockByNumber(t.Context(), 2, nil); err != nil {
		t.Fatal(err)
	}
	if b.height != 1 || b.block != b.chain.GetCanonicalHash(1) {
		t.Fatalf("block replay used %d/%v, want parent", b.height, b.block)
	}
	selected := rpc.BlockNumberOrHashWithNumber(2)
	child := &override.BlockOverrides{Number: (*hexutil.Big)(big.NewInt(3))}
	for _, tc := range []struct {
		name   string
		config *TraceCallConfig
		want   uint64
	}{
		{"post", nil, 2},
		{"post override", &TraceCallConfig{BlockOverrides: child}, 2},
		{"prefix", &TraceCallConfig{TxIndex: new(hexutil.Uint), BlockOverrides: child}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b.block = common.Hash{}
			if _, err := api.TraceCall(t.Context(), ethapi.TransactionArgs{To: &target}, &selected, tc.config); err != nil {
				t.Fatal(err)
			}
			if b.height != tc.want || b.block != b.chain.GetCanonicalHash(tc.want) {
				t.Fatalf("read %d/%v, want block %d", b.height, b.block, tc.want)
			}
		})
	}
}
