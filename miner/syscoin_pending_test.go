// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package miner

import (
	"bytes"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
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

func (*syscoinPendingTestDB) SyncKeyValue() error { return nil }

type syscoinPendingReadFaultDB struct {
	*syscoinPendingTestDB
	key []byte
	err error
}

func (db *syscoinPendingReadFaultDB) Get(key []byte) ([]byte, error) {
	if db.err != nil && bytes.Equal(key, db.key) {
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
		chain, err := core.NewBlockChain(db, nil, genesis, nil, engine, vm.Config{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { chain.Stop(); db.Close() })
		miner := New(NewMockBackend(chain, nil), testConfig, engine)
		work := miner.generateWork(&generateParams{noTxs: true}, false)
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
	db := &syscoinPendingReadFaultDB{syscoinPendingTestDB: &syscoinPendingTestDB{Database: rawdb.NewMemoryDatabase()}}
	backend := newTestWorkerBackend(t, &config, engine, db, 0)
	t.Cleanup(func() { backend.txPool.Close(); backend.chain.Stop(); db.Close() })
	hash := common.HexToHash("0x1234")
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
	wantErr := errors.New("local DA index read unavailable")
	db.key, db.err = append([]byte{'w'}, hash.Bytes()...), wantErr
	if block, err = miner.GenerateWorkSyscoin(testBankAddress, crypto.Keccak256Hash([]byte("template"))); block != nil || !errors.Is(err, wantErr) {
		t.Fatalf("failed read produced template=%v err=%v", block, err)
	}
	if pending, _, _ := miner.Pending(); pending != nil {
		t.Fatal("failed metadata read produced pending block")
	}
	db.err = nil
	if block, err = miner.GenerateWorkSyscoin(testBankAddress, crypto.Keccak256Hash([]byte("template"))); err != nil || block == nil {
		t.Fatalf("template did not recover after storage read resumed: %v", err)
	}
}

// Pause only the miner's engine after assembly. Canonical import uses the
// underlying engine and must be able to publish while pending work is paused.
type syscoinPendingEngine struct {
	consensus.Engine
	assembled chan struct{}
	resume    chan struct{}
	once      sync.Once
}

func (engine *syscoinPendingEngine) FinalizeAndAssemble(chain consensus.ChainHeaderReader, header *types.Header, statedb *state.StateDB, body *types.Body, receipts []*types.Receipt) (*types.Block, error) {
	block, err := engine.Engine.FinalizeAndAssemble(chain, header, statedb, body, receipts)
	engine.once.Do(func() {
		close(engine.assembled)
		<-engine.resume
	})
	return block, err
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
