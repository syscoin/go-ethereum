// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package miner

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/params"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

// SYSCOIN: pending-work fixtures simulate the storage barrier explicitly;
// they do not assert persistence across a storage restart.
type syscoinPendingTestDB struct{ ethdb.Database }

func (*syscoinPendingTestDB) SyncDurableKeyValue() error { return nil }

type syscoinPendingReadFaultDB struct {
	*syscoinPendingTestDB
	// The transaction indexer can read the database between templates.
	armed atomic.Bool
	key   []byte
	err   error
}

func (db *syscoinPendingReadFaultDB) Get(key []byte) ([]byte, error) {
	if db.armed.Load() && bytes.Equal(key, db.key) {
		return nil, db.err
	}
	return db.Database.Get(key)
}

func TestSyscoinTemplateDifficulty(t *testing.T) {
	// Exercise block one before Shanghai, between Shanghai and Nexus, and at Nexus.
	for _, fork := range []struct{ shanghai, nexus int64 }{{2, 3}, {1, 2}, {1, 1}} {
		genesis := core.DefaultTanenbaumGenesisBlock()
		config := *genesis.Config
		config.ShanghaiBlock, config.NexusBlock = big.NewInt(fork.shanghai), big.NewInt(fork.nexus)
		genesis.Config = &config
		db := &syscoinPendingTestDB{Database: rawdb.NewMemoryDatabase()}
		engine := beacon.New(ethash.NewFaker())
		chain, err := core.NewBlockChain(db, genesis, engine, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { chain.Stop(); db.Close() })
		miner := New(NewMockBackend(chain, nil), testConfig, engine)
		work := miner.generateWork(context.Background(), &generateParams{noTxs: true}, false)
		if work.err != nil {
			t.Fatal(work.err)
		}
		if err := engine.VerifyHeader(chain, work.block.Header()); err != nil {
			t.Errorf("forks %+v, template difficulty %v: %v", fork, work.block.Difficulty(), err)
		}
	}
}

func TestSyscoinTemplateReadFailureIsNotPublished(t *testing.T) {
	config := *params.AllEthashProtocolChanges
	config.SyscoinBlock, config.NexusBlock = big.NewInt(0), big.NewInt(0)
	engine := ethash.NewFaker()
	hash := common.HexToHash("0x1234")
	wantErr := errors.New("local DA index read unavailable")
	db := &syscoinPendingReadFaultDB{
		syscoinPendingTestDB: &syscoinPendingTestDB{Database: rawdb.NewMemoryDatabase()},
		key:                  append([]byte{'w'}, hash.Bytes()...),
		err:                  wantErr,
	}
	backend := newTestWorkerBackend(t, &config, engine, db, 0)
	t.Cleanup(func() { backend.txPool.Close(); backend.chain.Stop(); db.Close() })
	to := common.BytesToAddress([]byte{0x63})
	tx := types.MustSignNewTx(testBankKey, types.MakeSigner(&config, big.NewInt(1), 0), &types.LegacyTx{
		Nonce: 0, To: &to, Gas: 100_000, GasPrice: big.NewInt(params.InitialBaseFee * 2), Data: hash.Bytes(),
	})
	if errs := backend.txPool.Add([]*types.Transaction{tx}, true); len(errs) != 1 || errs[0] != nil {
		t.Fatalf("pending precompile transaction: %v", errs)
	}
	miner := New(backend, testConfig, engine)
	block, err := miner.GenerateWorkSyscoin(testBankAddress, crypto.Keccak256Hash([]byte("template")))
	if err != nil || block == nil || len(block.Transactions()) != 1 {
		t.Fatalf("ordinary template: block=%v err=%v", block, err)
	}
	db.armed.Store(true)
	if block, err = miner.GenerateWorkSyscoin(testBankAddress, crypto.Keccak256Hash([]byte("template"))); block != nil || !errors.Is(err, wantErr) {
		t.Fatalf("failed read produced template=%v err=%v", block, err)
	}
	if pending, _, _ := miner.Pending(); pending != nil {
		t.Fatal("failed metadata read produced pending block")
	}
	db.armed.Store(false)
	if block, err = miner.GenerateWorkSyscoin(testBankAddress, crypto.Keccak256Hash([]byte("template"))); err != nil || block == nil {
		t.Fatalf("template did not recover after storage read resumed: %v", err)
	}
}

// Pause only the miner's engine after finalization. Canonical import uses the
// underlying engine and must be able to publish while pending work is paused.
type syscoinPendingEngine struct {
	consensus.Engine
	assembled chan struct{}
	resume    chan struct{}
	once      sync.Once
}

func (engine *syscoinPendingEngine) Finalize(chain consensus.ChainHeaderReader, header *types.Header, statedb vm.StateDB, body *types.Body) {
	engine.Engine.Finalize(chain, header, statedb, body)
	engine.once.Do(func() {
		close(engine.assembled)
		<-engine.resume
	})
}

func TestSyscoinPendingBuildAcrossMetadataPublication(t *testing.T) {
	config := *params.AllEthashProtocolChanges
	config.SyscoinBlock, config.NexusBlock = big.NewInt(0), big.NewInt(0)
	db, engine := &syscoinPendingTestDB{Database: rawdb.NewMemoryDatabase()}, ethash.NewFaker()
	backend := newTestWorkerBackend(t, &config, engine, db, 0)
	t.Cleanup(func() { backend.txPool.Close(); backend.chain.Stop(); db.Close() })
	genDB, blocks, _ := core.GenerateChainWithGenesis(backend.genesis, engine, 1, nil)
	t.Cleanup(func() { genDB.Close() })
	block := blocks[0]
	block.NevmBlockConnect = &types.NEVMBlockConnect{
		Block: block, Sysblockhash: string(bytes.Repeat([]byte{0x11}, common.HashLength)),
		Diff: new(wire.NEVMAddressDiff),
	}
	if _, err := backend.chain.InsertChain(blocks); err != nil {
		t.Fatal(err)
	}
	gate := &syscoinPendingEngine{Engine: engine, assembled: make(chan struct{}), resume: make(chan struct{})}
	miner := New(backend, testConfig, gate)
	var release sync.Once
	defer release.Do(func() { close(gate.resume) })
	result := make(chan *types.Block, 1)
	go func() { pending, _, _ := miner.Pending(); result <- pending }()
	select {
	case <-gate.assembled:
	case <-time.After(5 * time.Second):
		t.Fatal("pending build did not reach assembly")
	}
	updated := make(chan error, 1)
	go func() {
		if err := backend.chain.SetHead(0); err != nil {
			updated <- err
			return
		}
		block.NevmBlockConnect = &types.NEVMBlockConnect{
			Block: block, Sysblockhash: string(bytes.Repeat([]byte{0x22}, common.HashLength)),
			Diff: new(wire.NEVMAddressDiff),
		}
		_, err := backend.chain.InsertChain(blocks)
		updated <- err
	}()
	select {
	case err := <-updated:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pending build prevented canonical publication")
	}
	if backend.chain.CurrentBlock().Hash() != block.Hash() || string(backend.chain.ReadSYSHash(1)) != block.NevmBlockConnect.Sysblockhash {
		t.Fatal("fixture did not reconnect the same NEVM parent with a new SYS pair")
	}
	release.Do(func() { close(gate.resume) })
	select {
	case pending := <-result:
		if pending != nil {
			t.Fatal("pending work spanning metadata publication was returned")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pending build did not finish after publication")
	}
	if cached := miner.pending.resolve(block.Hash()); cached != nil {
		t.Fatal("pending work spanning metadata publication was cached")
	}
	rebuilt, _, _ := miner.Pending()
	if rebuilt == nil || rebuilt.ParentHash() != block.Hash() {
		t.Fatal("pending retry did not rebuild on the reconnected parent")
	}
	if reused, _, _ := miner.Pending(); reused != rebuilt {
		t.Fatal("stable pending retry did not reuse the rebuilt result")
	}
}

// SYSCOIN: the first post-cutover template must apply the migration without
// importing Ethereum withdrawals, even when overrides bypass the txpool.
func TestSyscoinVaultTemplateMigration(t *testing.T) {
	genesis := core.DefaultTanenbaumGenesisBlock()
	config := *genesis.Config
	config.ShanghaiBlock, config.NexusBlock = big.NewInt(1), big.NewInt(1)
	config.LibertyBlock, config.VaultMigrationBlock = big.NewInt(1), big.NewInt(1)
	genesis.Config = &config
	genesis.Alloc = types.GenesisAlloc{
		params.VaultManager:   {Balance: big.NewInt(37)},
		config.VaultManagerV2: {Balance: big.NewInt(5)},
	}
	db := &syscoinPendingTestDB{Database: rawdb.NewMemoryDatabase()}
	engine := beacon.New(ethash.NewFaker())
	chain, err := core.NewBlockChain(db, genesis, engine, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { chain.Stop(); db.Close() })
	m := New(NewMockBackend(chain, nil), testConfig, engine)
	work := m.generateWork(context.Background(), &generateParams{noTxs: true}, false)
	if work.err != nil {
		t.Fatal(work.err)
	}
	if from, to := work.stateDB.GetBalance(params.VaultManager), work.stateDB.GetBalance(config.VaultManagerV2); !from.IsZero() || to.CmpUint64(42) != 0 {
		t.Fatalf("template vault balances %v and %v, want 0 and 42", from, to)
	}
	if h := work.block.Header(); h.WithdrawalsHash != nil || h.RequestsHash != nil || h.BlobGasUsed != nil || h.ExcessBlobGas != nil || h.ParentBeaconRoot != nil {
		t.Fatal("unexpected consensus-layer fields in NEVM template")
	}
	withdrawal := m.generateWork(context.Background(), &generateParams{noTxs: true, withdrawals: types.Withdrawals{}}, false)
	if withdrawal.err == nil || withdrawal.block != nil {
		t.Fatal("accepted a withdrawal list on NEVM")
	}
	blob := m.generateWork(context.Background(), &generateParams{forceOverrides: true, overrideTxs: []*types.Transaction{types.NewTx(&types.BlobTx{})}}, false)
	if !errors.Is(blob.err, core.ErrTxTypeNotSupported) || blob.block != nil {
		t.Fatalf("blob override error = %v, want unsupported type", blob.err)
	}
}
