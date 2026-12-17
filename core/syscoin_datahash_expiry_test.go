// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package core

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
)

// SYSCOIN: pruning happens inside the rawdb write, even on a block with no
// version hashes. DATAHASH must see the same membership after a restart.
func TestHeaderChainSyscoinDataHashExpiry(t *testing.T) {
	genesis, engine := DefaultSyscoinGenesisBlock(), ethash.NewFaker()
	db, _, _ := GenerateChainWithGenesis(genesis, engine, 0, nil)
	defer db.Close()
	open := func() *HeaderChain {
		t.Helper()
		hc, err := NewHeaderChain(db, genesis.Config, engine, func() bool { return false })
		if err != nil {
			t.Fatal(err)
		}
		return hc
	}
	hc := open()
	start := genesis.Config.NexusBlock.Uint64()
	expiry := start + rawdb.DataBlockLimit
	first, second, fresh := common.HexToHash("0x11"), common.HexToHash("0x22"), common.HexToHash("0x33")
	check := func(label string, chain *HeaderChain, height uint64, hash common.Hash, want []byte) {
		t.Helper()
		if got := chain.ReadDataHash(hash); !bytes.Equal(got, want) {
			t.Errorf("%s: ReadDataHash(%x) = %x, want %x", label, hash, got, want)
		}
		db, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatal(err)
		}
		header := &types.Header{Number: new(big.Int).SetUint64(height), Difficulty: new(big.Int)}
		evm := vm.NewEVM(NewEVMBlockContext(header, chain, nil), db, chain.Config(), vm.Config{})
		out, _, err := evm.StaticCall(common.Address{}, common.HexToAddress("0x63"), hash[:], vm.NewGasBudget(params.SYSDataHashGas, 0))
		if err != nil || !bytes.Equal(out, want) {
			t.Errorf("%s: DATAHASH(%x) = %x, %v, want %x", label, hash, out, err, want)
		}
	}

	batch := hc.newSyscoinCacheBatch(db.NewBatch())
	hc.WriteDataHashes(batch, start, []*common.Hash{&first})
	hc.WriteDataHashes(batch, start+1, []*common.Hash{&second})
	check("uncommitted", hc, start, first, nil)
	if err := batch.Write(); err != nil {
		t.Fatal(err)
	}
	hc.WriteDataHashes(db, expiry-1, nil)
	check("last retained", hc, expiry, first, first[:])

	batch.Reset()
	hc.WriteDataHashes(batch, expiry, nil)
	check("prune pending", hc, expiry, first, first[:])
	if err := batch.Write(); err != nil {
		t.Fatal(err)
	}
	check("empty block warm", hc, expiry+1, first, nil)
	check("empty block restarted", open(), expiry+1, first, nil)
	check("next retained", hc, expiry+1, second, second[:])

	batch.Reset()
	hc.WriteDataHashes(batch, expiry+1, []*common.Hash{&fresh})
	check("replacement pending", hc, expiry+1, fresh, nil)
	if err := batch.Write(); err != nil {
		t.Fatal(err)
	}
	check("nonempty block warm", hc, expiry+2, second, nil)
	check("nonempty block restarted", open(), expiry+2, second, nil)
	check("new entry", hc, expiry+2, fresh, fresh[:])
}
