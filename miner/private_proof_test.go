// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package miner

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/txpool/legacypool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/podaproof"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/params"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

// Rebuild the two-leaf Core fixture around the new miner test chain. The typed
// publication transaction, real wrap wire and verifier bytecodes stay unchanged.
func pairReferencePublication(t *testing.T, p podaproof.Publication, b *types.Block, key [33]byte) podaproof.Publication {
	t.Helper()
	previous, err := p.Verify(key[:])
	if err != nil {
		t.Fatal(err)
	}
	cb, err := hex.DecodeString(p.Coinbase)
	if err != nil {
		t.Fatal(err)
	}
	old := append([]byte("nevm"), previous.NEVMHash.Bytes()...)
	old = append(old, previous.TxRoot.Bytes()...)
	old = append(old, previous.ReceiptRoot.Bytes()...)
	if bytes.Count(cb, old) != 1 {
		t.Fatal("unexpected commitment count")
	}
	fresh := append([]byte("nevm"), b.Hash().Bytes()...)
	fresh = append(fresh, b.TxHash().Bytes()...)
	fresh = append(fresh, b.ReceiptHash().Bytes()...)
	cb = bytes.Replace(cb, old, fresh, 1)
	p.Coinbase = hex.EncodeToString(cb)
	cbID := chainhash.DoubleHashH(cb)
	p.Siblings = []string{cbID.String(), previous.TxID.String()}
	p.Index = 1
	root := chainhash.DoubleHashH(append(cbID.CloneBytes(), previous.TxID[:]...))
	hdr, e := hex.DecodeString(p.Header)
	if e != nil {
		t.Fatal(e)
	}
	copy(hdr[36:68], root[:])
	p.Header = hex.EncodeToString(hdr)
	p.BlockHash = chainhash.DoubleHashH(hdr).String()
	if _, err := p.Verify(key[:]); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPrivateProofTemplateImportAndColdReplay(t *testing.T) {
	var f struct {
		Statement   common.Hash
		Blob        hexutil.Bytes
		Publication podaproof.Publication
		Contracts   map[string]struct {
			Address  common.Address
			Code     hexutil.Bytes
			CodeHash common.Hash
		}
	}
	input, e := os.Open("../core/testdata/private-gkr-ref.json.gz")
	if e != nil {
		t.Fatal(e)
	}
	defer input.Close()
	gz, e := gzip.NewReader(input)
	if e != nil {
		t.Fatal(e)
	}
	defer gz.Close()
	if e = json.NewDecoder(gz).Decode(&f); e != nil {
		t.Fatal(e)
	}
	relayCode, e := os.ReadFile("../core/testdata/reference-relay.bin")
	if e != nil {
		t.Fatal(e)
	}
	relay := common.HexToAddress("0x7bDD2716e9Cc784a4c0BcEC0320D923915bdcFdd")
	relayHash := crypto.Keccak256Hash(relayCode)
	if relayHash != common.HexToHash("0xd9115077528d8106b8eef57af787d15bf8103cc34fb5ca872b23ea7ffb2a2749") {
		t.Fatal("relay runtime changed")
	}
	cfg := *params.AllEthashProtocolChanges
	cfg.ChainID = big.NewInt(31337)
	cfg.SyscoinBlock = big.NewInt(0)
	cfg.NexusBlock = big.NewInt(0)
	cfg.ShanghaiBlock = big.NewInt(0)
	cfg.LibertyBlock = big.NewInt(0)
	cfg.PrivateGKR = &params.PrivateGKRConfig{Block: 2, Relay: relay, RelayCodeHash: relayHash}
	alloc := types.GenesisAlloc{testBankAddress: {Balance: testBankFunds}, relay: {Code: relayCode, Balance: new(big.Int)}}
	for _, c := range f.Contracts {
		alloc[c.Address] = types.Account{Code: c.Code, Balance: new(big.Int)}
	}
	cfg.TerminalTotalDifficulty = new(big.Int)
	gs := &core.Genesis{Difficulty: new(big.Int), Config: &cfg, Alloc: alloc, GasLimit: 30_000_000, BaseFee: big.NewInt(params.InitialBaseFee)}
	engine := beacon.New(ethash.NewFaker())
	key := podaproof.VersionHash(f.Blob)
	newChain := func(db ethdb.Database, a podaproof.Archive) *core.BlockChain {
		t.Helper()
		cache := core.DefaultCacheConfigWithScheme(rawdb.HashScheme)
		cache.PrivateProofArchive = string(a)
		cache.TrieDirtyDisabled = true
		cache.SnapshotLimit = 0
		chain, e := core.NewBlockChain(db, cache, gs, nil, engine, vm.Config{}, nil)
		if e != nil {
			t.Fatal(e)
		}
		return chain
	}
	authorArchive := podaproof.Archive(t.TempDir())
	authorDB := &syscoinPendingTestDB{rawdb.NewMemoryDatabase()}
	defer authorDB.Close()
	author := newChain(authorDB, authorArchive)
	defer author.Stop()
	genDB, parents, _ := core.GenerateChainWithGenesis(gs, engine, 1, nil)
	defer genDB.Close()
	parent := parents[0]
	pub := pairReferencePublication(t, f.Publication, parent, key)
	published, _ := pub.Verify(key[:])
	pair := func(b *types.Block, hash []byte) {
		b.NevmBlockConnect = &types.NEVMBlockConnect{Block: b, Sysblockhash: string(hash), Diff: new(wire.NEVMAddressDiff)}
	}
	pair(parent, published.CoreHash[:])
	if _, e = author.InsertChain(types.Blocks{parent}); e != nil {
		t.Fatal(e)
	}
	data, e := pub.Calldata(1, key, f.Statement)
	if e != nil {
		t.Fatal(e)
	}
	pool, e := txpool.New(testTxPoolConfig.PriceLimit, author, []txpool.SubPool{legacypool.New(testTxPoolConfig, author)})
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	tx := types.MustSignNewTx(testBankKey, types.MakeSigner(&cfg, big.NewInt(2), parent.Time()+1), &types.LegacyTx{To: &relay, Gas: 11_000_000, GasPrice: big.NewInt(params.InitialBaseFee * 2), Data: data})
	if errs := pool.Add([]*types.Transaction{tx}, true); len(errs) != 1 || errs[0] != nil {
		t.Fatalf("txpool: %v", errs)
	}
	miner := New(&testWorkerBackend{db: authorDB, chain: author, txPool: pool, genesis: gs}, testConfig, engine)
	build := func() *types.Block {
		t.Helper()
		block, e := miner.GenerateWorkSyscoin(testBankAddress, common.HexToHash("0x123"))
		if e != nil {
			t.Fatal(e)
		}
		return block
	}
	if block := build(); len(block.Transactions()) != 0 {
		t.Fatal("template included unavailable proof")
	}
	if e = authorArchive.Store(f.Blob, key); e != nil {
		t.Fatal(e)
	}
	block := build()
	if len(block.Transactions()) != 1 || block.Transactions()[0].Hash() != tx.Hash() {
		t.Fatal("template did not include staged reference")
	}
	pair(block, bytes.Repeat([]byte{0xa5}, 32))
	if _, e = author.InsertChain(types.Blocks{block}); e != nil {
		t.Fatal(e)
	}
	assertAccepted := func(c *core.BlockChain) {
		t.Helper()
		receipts := c.GetReceiptsByHash(block.Hash())
		if len(receipts) != 1 || receipts[0].Status != types.ReceiptStatusSuccessful {
			t.Fatalf("reference receipt %v", receipts)
		}
		st, e := c.State()
		if e != nil {
			t.Fatal(e)
		}
		slot := crypto.Keccak256Hash(f.Statement[:], make([]byte, 32))
		if st.GetState(f.Contracts["adapter"].Address, slot) != common.HexToHash("0x1") {
			t.Fatal("genuine verifier receipt absent")
		}
	}
	assertAccepted(author)
	// A new validator sees the same signed blocks, but has no local bytes.
	coldDB := &syscoinPendingTestDB{rawdb.NewMemoryDatabase()}
	defer coldDB.Close()
	coldArchive := podaproof.Archive(t.TempDir())
	cold := newChain(coldDB, coldArchive)
	defer func() {
		if cold != nil {
			cold.Stop()
		}
	}()
	if _, e = cold.InsertChain(types.Blocks{parent}); e != nil {
		t.Fatal(e)
	}
	var invalid *consensus.InvalidBlockError
	if _, e = cold.InsertChain(types.Blocks{block}); !errors.Is(e, podaproof.ErrUnavailable) || errors.As(e, &invalid) {
		t.Fatalf("unavailable block classified incorrectly: %v", e)
	}
	if cold.CurrentBlock().Hash() != parent.Hash() {
		t.Fatal("unavailable block advanced head")
	}
	if e = coldArchive.Store(f.Blob, key); e != nil {
		t.Fatal(e)
	}
	if _, e = cold.InsertChain(types.Blocks{block}); e != nil {
		t.Fatal("retry same block", e)
	}
	assertAccepted(cold)
	cold.Stop()
	cold = nil
	// Reopening an already validated state requires no historical blob.
	reopened := newChain(coldDB, podaproof.Archive(t.TempDir()))
	defer reopened.Stop()
	if reopened.CurrentBlock().Hash() != block.Hash() {
		t.Fatal("validated head lost on reopen")
	}
	assertAccepted(reopened)
	t.Logf("template/import/replay hash %s, signed tx %s, verified state root %s", block.Hash(), tx.Hash(), block.Root())
}
