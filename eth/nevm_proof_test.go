// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package eth

import (
	"bytes"
	"context"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/internal/ethapi"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

func TestNativeProofReceiptActivation(t *testing.T) {
	cfg := *params.AllEthashProtocolChanges
	cfg.SyscoinBlock, cfg.NexusBlock = big.NewInt(0), big.NewInt(1)
	cfg.ProofReceiptBlock = big.NewInt(2)
	addr := common.HexToAddress("0x67")
	for i := int64(1); i <= 2; i++ {
		rules := cfg.Rules(big.NewInt(i), false, 0)
		_, enabled := vm.ActivePrecompiledContracts(rules)[addr]
		if enabled != (i == 2) || slices.Contains(vm.ActivePrecompiles(rules), addr) != enabled {
			t.Fatalf("inconsistent receipt precompile activation at %d", i)
		}
	}
	before := cfg
	before.ProofReceiptBlock = nil
	if before.CheckCompatible(&cfg, 1, 0) != nil || before.CheckCompatible(&cfg, 2, 0) == nil {
		t.Fatal("incorrect proof fork compatibility boundary")
	}
}

func TestNativePoDAProofLookup(t *testing.T) {
	config := *params.AllEthashProtocolChanges
	config.ProofReceiptBlock = big.NewInt(1)
	config.LibertyBlock = big.NewInt(0)
	config.SyscoinBlock, config.NexusBlock = big.NewInt(0), big.NewInt(0)
	gs := &core.Genesis{Config: &config, BaseFee: big.NewInt(params.InitialBaseFee), GasLimit: 5_000_000}
	db, engine := newNEVMTestMemoryDatabase(), ethash.NewFaker()
	defer db.Close()
	chain, err := core.NewBlockChain(db, core.DefaultCacheConfigWithScheme(rawdb.HashScheme), gs, nil, engine, vm.Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	genDB, blocks, _ := core.GenerateChainWithGenesis(gs, engine, 3, nil)
	defer genDB.Close()
	eth := &Ethereum{blockchain: chain, chainDb: db, engine: engine, handler: &handler{peers: &peerSet{}}}
	backend := &EthAPIBackend{eth: eth}
	server := &ZMQRep{eth: eth}
	key := common.HexToHash("0x42")
	proof := append([]byte{2}, key[:]...)
	call := append(crypto.Keccak256([]byte("receipt(bytes32)"))[:4], key[:]...)
	zero := make([]byte, common.HashLength)
	send := func(i int, entries ...[]byte) string {
		t.Helper()
		pair := makeNEVMConnect(blocks[i], blocks[i].Hash().Bytes())
		var msg wire.NEVMBlockWire
		if err := msg.Deserialize(bytes.NewReader(nevmConnectTestPayload(t, pair))); err != nil {
			t.Fatal(err)
		}
		msg.VersionHashes = entries
		var buf bytes.Buffer
		if err := msg.Serialize(&buf); err != nil {
			t.Fatal(err)
		}
		var parent common.Hash
		if i > 0 {
			parent = blocks[i-1].Hash()
		}
		return server.handleNEVMConnectPair(nevmTestPositionedPayload(uint64(i+1), parent, buf.Bytes()))
	}
	queryAt := func(address byte, input hexutil.Bytes, at rpc.BlockNumberOrHash) (*core.ExecutionResult, error) {
		addr := common.BytesToAddress([]byte{address})
		gas := hexutil.Uint64(1000000)
		return ethapi.DoCall(context.Background(), backend, ethapi.TransactionArgs{To: &addr, Input: &input, Gas: &gas}, at, nil, nil, 5*time.Second, uint64(gas))
	}
	query := func(address byte, input hexutil.Bytes) (*core.ExecutionResult, error) {
		return queryAt(address, input, rpc.BlockNumberOrHashWithNumber(rpc.LatestBlockNumber))
	}
	assertReceipt := func(at rpc.BlockNumberOrHash, want []byte) {
		t.Helper()
		result, err := queryAt(0x67, call, at)
		if err != nil || result == nil || result.Err != nil || !bytes.Equal(result.Return(), want) {
			t.Fatalf("receipt at %v: got %v %v, want %x", at, result, err, want)
		}
	}
	check := func(legacy, typed []byte) {
		t.Helper()
		for _, c := range []struct {
			addr     byte
			in, want []byte
		}{{0x63, key[:], legacy}, {0x67, call, typed}} {
			result, err := query(c.addr, c.in)
			if err != nil || result == nil || result.Err != nil || !bytes.Equal(result.Return(), c.want) {
				t.Fatalf("query %x got %v %v want %x", c.in, result, err, c.want)
			}
		}
		if got, err := backend.ReadDataHash(context.Background(), key); err != nil || !bytes.Equal(got, legacy) {
			t.Fatalf("legacy RPC got %x %v", got, err)
		}
	}
	for _, bad := range [][]byte{nil, make([]byte, 31), append([]byte{1}, key[:]...), make([]byte, 34)} {
		if got := send(0, bad); !strings.HasPrefix(got, "error:") {
			t.Fatalf("bad commitment %x: %s", bad, got)
		}
	}
	if got := send(0, key[:]); got != "connected" {
		t.Fatal(got)
	}
	check(key[:], zero)
	finalized := rpc.BlockNumberOrHashWithNumber(rpc.FinalizedBlockNumber)
	one := rpc.BlockNumberOrHashWithHash(blocks[0].Hash(), true)
	two := rpc.BlockNumberOrHashWithNumber(2)
	if err := chain.SetSyscoinFinality(1, blocks[0].Hash().Bytes()); err != nil {
		t.Fatal(err)
	}
	assertReceipt(finalized, zero)
	for _, i := range []int{1, 1, 2} {
		if got := send(i, proof); got != "connected" {
			t.Fatal(got)
		}
		check(key[:], key[:])
		assertReceipt(finalized, zero)
		assertReceipt(one, zero)
		assertReceipt(two, key[:])
	}
	// Replaying transactions inside the carrier must still see the parent.
	for i, want := range [][]byte{nil, key[:]} {
		for _, replay := range []core.ChainContext{ethapi.NewReplayChainContext(context.Background(), backend), core.NewBlockBuildChainContext(chain)} {
			ctx := core.NewEVMBlockContext(blocks[i+1].Header(), replay, nil)
			if got := ctx.ReadProofHash(key); !bytes.Equal(got, want) || ctx.MetadataReadError() != nil {
				t.Fatalf("in-block receipt at %d from %T: %x, %v", i+2, replay, got, ctx.MetadataReadError())
			}
		}
	}
	for _, i := range []int{2, 1} {
		if err := eth.DeleteBlock(makeNEVMDisconnect(blocks[i].Hash().Bytes())); err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			check(key[:], key[:])
		}
	}
	check(key[:], zero)
	if got := send(1); got != "connected" {
		t.Fatal(got)
	}
	if got := send(2); got != "connected" {
		t.Fatal(got)
	}
	assertReceipt(two, zero)
	for _, i := range []int{2, 1} {
		if err := eth.DeleteBlock(makeNEVMDisconnect(blocks[i].Hash().Bytes())); err != nil {
			t.Fatal(err)
		}
	}
	if got := send(1, proof); got != "connected" {
		t.Fatal(got)
	}
	check(key[:], key[:])
	for _, invalid := range [][]byte{key[:], proof, call[:35], append(call, 0), make([]byte, 36)} {
		if result, err := query(0x67, invalid); err == nil && result.Err == nil {
			t.Fatalf("bad receipt call succeeded: %x", invalid)
		}
	}
	if result, err := query(0x63, proof); err == nil && result.Err == nil {
		t.Fatal("ordinary precompile accepted tagged receipt")
	}
	if err := chain.SetSyscoinFinality(2, blocks[1].Hash().Bytes()); err != nil {
		t.Fatal(err)
	}
	assertReceipt(finalized, key[:])
	if err := db.Put(append([]byte{'w'}, proof...), []byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := query(0x67, call); err == nil {
		t.Fatal("corrupt proof index returned a normal result")
	}
	if err := rawdb.EnsureDataHashIndex(db, 2); err != nil {
		t.Fatal(err)
	}
	// Advance only the metadata window; the anchored finalized EVM state and
	// its canonical header stay exactly the same throughout this fixture.
	for n := uint64(3); n <= rawdb.DataBlockLimit+2; n++ {
		if err := rawdb.WriteDataHashes(db, db, n, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := rawdb.ReadProofHashWithError(db, key); err != nil || len(got) != 0 {
		t.Fatalf("live receipt should have expired, got %x %v", got, err)
	}
	assertReceipt(finalized, key[:])
	assertReceipt(one, zero)
}
