// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package core

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

func assertInvalidBlockClass(t *testing.T, err error, invalid bool) {
	t.Helper()
	var tagged *consensus.InvalidBlockError
	if errors.As(err, &tagged) != invalid {
		t.Fatalf("invalid marker = %v, want %v; error: %v", tagged != nil, invalid, err)
	}
}

func classificationChain(t *testing.T, db ethdb.Database, syscoin bool) (*BlockChain, *Genesis, *ethash.Ethash) {
	t.Helper()
	config := *params.AllEthashProtocolChanges
	if syscoin {
		config.SyscoinBlock = big.NewInt(0)
	}
	genesis := &Genesis{Config: &config, BaseFee: big.NewInt(params.InitialBaseFee)}
	engine := ethash.NewFaker()
	chain, err := NewBlockChain(db, genesis, engine, DefaultConfig().WithStateScheme(rawdb.HashScheme))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(chain.Stop)
	return chain, genesis, engine
}

func pairClassificationBlock(block *types.Block) {
	block.NevmBlockConnect = &types.NEVMBlockConnect{
		Block: block, Sysblockhash: string(bytes.Repeat([]byte{0x42}, common.HashLength)),
		Diff: new(wire.NEVMAddressDiff),
	}
}

func TestNEVMImportErrorClassification(t *testing.T) {
	for _, scenario := range []string{"valid", "header", "state", "mutable-body", "future", "unknown-parent", "future-unpaired", "unknown-parent-unpaired"} {
		t.Run(scenario, func(t *testing.T) {
			name, unpaired := strings.CutSuffix(scenario, "-unpaired")
			db := &syscoinDurabilityDB{Database: rawdb.NewMemoryDatabase()}
			t.Cleanup(func() { db.Close() })
			chain, genesis, engine := classificationChain(t, db, !unpaired)
			genDB, blocks, _ := GenerateChainWithGenesis(genesis, engine, 1, nil)
			defer genDB.Close()
			header := blocks[0].Header()
			switch name {
			case "header":
				header.GasUsed = header.GasLimit + 1
			case "state":
				header.Root[0] ^= 1
			case "mutable-body":
				header.TxHash[0] ^= 1
			case "future":
				header.Time = uint64(time.Now().Add(time.Hour).Unix())
			case "unknown-parent":
				header.ParentHash[0] ^= 1
			}
			block := types.NewBlockWithHeader(header).WithBody(*blocks[0].Body())
			if !unpaired {
				pairClassificationBlock(block)
			}
			_, err := chain.InsertChain(types.Blocks{block})
			if name == "valid" {
				if err != nil || chain.CurrentBlock().Hash() != block.Hash() {
					t.Fatalf("valid import: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected rejected import")
			}
			wantBad := name == "header" || name == "state"
			assertInvalidBlockClass(t, err, wantBad)
			if got := rawdb.ReadBadBlock(db, block.Hash()) != nil; got != wantBad {
				t.Fatalf("bad-block diagnostic for %s: got %t, want %t", name, got, wantBad)
			}
			if chain.CurrentBlock().Hash() != genesis.ToBlock().Hash() {
				t.Fatal("rejected import changed the canonical head")
			}
			if unpaired {
				wantErr := consensus.ErrFutureBlock
				if name == "unknown-parent" {
					wantErr = consensus.ErrUnknownAncestor
				}
				if !errors.Is(err, wantErr) {
					t.Fatalf("unpaired block: got %v, want %v", err, wantErr)
				}
			}
		})
	}
}

// SYSCOIN: Fail only the optional bad-block write in an otherwise working database.
type badBlockWriteFailureDB struct {
	*syscoinDurabilityDB
	writeAttempts int
}

func (db *badBlockWriteFailureDB) Put(key, value []byte) error {
	if bytes.Equal(key, []byte("InvalidBlock")) {
		db.writeAttempts++
		return errors.New("bad-block diagnostics unavailable")
	}
	return db.syscoinDurabilityDB.Put(key, value)
}

func TestNEVMImportSurvivesBadBlockDiagnosticWriteFailure(t *testing.T) {
	db := &badBlockWriteFailureDB{syscoinDurabilityDB: &syscoinDurabilityDB{Database: rawdb.NewMemoryDatabase()}}
	t.Cleanup(func() { db.Close() })
	chain, genesis, engine := classificationChain(t, db, true)
	genDB, blocks, _ := GenerateChainWithGenesis(genesis, engine, 1, nil)
	defer genDB.Close()

	header := blocks[0].Header()
	header.Root[0] ^= 1
	invalid := blocks[0].WithSeal(header)
	pairClassificationBlock(invalid)
	_, err := chain.InsertChain(types.Blocks{invalid})
	assertInvalidBlockClass(t, err, true)
	if db.writeAttempts != 1 || chain.CurrentBlock().Hash() != genesis.ToBlock().Hash() {
		t.Fatalf("diagnostic write attempts %d, chain head %v", db.writeAttempts, chain.CurrentBlock().Hash())
	}
	pairClassificationBlock(blocks[0])
	if _, err := chain.InsertChain(blocks); err != nil || chain.CurrentBlock().Hash() != blocks[0].Hash() {
		t.Fatalf("subsequent valid import: head %v, err %v", chain.CurrentBlock().Hash(), err)
	}
}

type classificationFaultDB struct {
	ethdb.Database
	mu         sync.Mutex
	fault      error
	faultKey   []byte
	captureKey bool
	reads      atomic.Uint64
}

// SYSCOIN: preserve the simulated import baseline through read fault injection.
func (db *classificationFaultDB) SyncDurableKeyValue() error { return ethdb.SyncKeyValue(db.Database) }

func (db *classificationFaultDB) Get(key []byte) ([]byte, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.captureKey {
		db.faultKey = bytes.Clone(key)
	}
	if bytes.Equal(key, db.faultKey) {
		db.reads.Add(1)
	}
	if db.fault != nil && (db.faultKey == nil || bytes.Equal(key, db.faultKey)) {
		return nil, db.fault
	}
	return db.Database.Get(key)
}

func (db *classificationFaultDB) Put(key, value []byte) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.captureKey {
		db.faultKey = bytes.Clone(key)
	}
	return db.Database.Put(key, value)
}

func (db *classificationFaultDB) setFault(err error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.fault = err
}

func (db *classificationFaultDB) setCapture(enabled bool) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.captureKey = enabled
}

func TestBlockPrefetchUnavailableScratchState(t *testing.T) {
	db := &syscoinDurabilityDB{Database: rawdb.NewMemoryDatabase()}
	t.Cleanup(func() { db.Close() })
	chain, genesis, engine := classificationChain(t, db, true)
	genDB, blocks, _ := GenerateChainWithGenesis(genesis, engine, 2, nil)
	defer genDB.Close()
	for _, block := range blocks {
		pairClassificationBlock(block)
	}
	missing := common.HexToHash("0x1234")
	// SYSCOIN: execution and prefetch share one reader now. A missing root
	// must fail before either receives a usable state.
	var interrupt atomic.Bool
	var index atomic.Int64
	index.Store(-1)
	scratch, cleanup, err := chain.setupExecutionState(missing, blocks[1], vm.Config{}, ExecuteConfig{}, &interrupt, &index)
	if cleanup != nil {
		interrupt.Store(true)
		cleanup(nil)
	}
	if err == nil || scratch != nil {
		t.Fatal("execution state opened without a usable parent root")
	}
	if _, err := chain.InsertChain(blocks); err != nil || chain.CurrentBlock().Hash() != blocks[1].Hash() {
		t.Fatalf("import after skipped prefetch: head %v, err %v", chain.CurrentBlock().Hash(), err)
	}
}

func TestNEVMProcessorChainReadErrorOverridesInvalidity(t *testing.T) {
	t.Run("sys-hash", func(t *testing.T) { testProcessorChainReadError(t, false) })
	t.Run("proof-receipt", func(t *testing.T) { testProcessorChainReadError(t, true) })
}

func testProcessorChainReadError(t *testing.T, proof bool) {
	db := &classificationFaultDB{Database: &syscoinDurabilityDB{Database: rawdb.NewMemoryDatabase()}}
	t.Cleanup(func() { db.Close() })
	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatal(err)
	}
	config := *params.AllEthashProtocolChanges
	config.SyscoinBlock = big.NewInt(0)
	contract := common.HexToAddress("0x7777")
	genesis := &Genesis{Config: &config, BaseFee: big.NewInt(params.InitialBaseFee), Alloc: types.GenesisAlloc{
		crypto.PubkeyToAddress(key.PublicKey): {Balance: new(big.Int).Exp(big.NewInt(10), big.NewInt(20), nil)},
		contract:                              {Code: []byte{byte(vm.PUSH1), 1, byte(vm.SYSBLOCKHASH), byte(vm.POP), byte(vm.STOP)}},
	}}
	var input []byte
	digest := common.HexToHash("0x42")
	if proof {
		config.LibertyBlock, config.NexusBlock, config.ProofReceiptBlock = big.NewInt(0), big.NewInt(0), big.NewInt(1)
		contract = common.HexToAddress("0x67")
		input = append(crypto.Keccak256([]byte("receipt(bytes32)"))[:4], digest[:]...)
	}
	engine := ethash.NewFaker()
	chain, err := NewBlockChain(db, genesis, engine, DefaultConfig().WithStateScheme(rawdb.HashScheme))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(chain.Stop)
	newTx := func(nonce uint64) *types.Transaction {
		return types.MustSignNewTx(key, types.LatestSigner(&config), &types.LegacyTx{
			Nonce: nonce, To: &contract, Data: input, Gas: 50000, GasPrice: big.NewInt(params.InitialBaseFee),
		})
	}
	genDB, blocks, _ := GenerateChainWithGenesis(genesis, engine, 2, func(i int, b *BlockGen) {
		if i == 1 {
			b.AddTxWithChain(chain, newTx(0))
			b.AddTxWithChain(chain, newTx(1))
		}
	})
	defer genDB.Close()
	pairClassificationBlock(blocks[0])
	if proof {
		blocks[0].NevmBlockConnect.ProofHashes = []*common.Hash{&digest}
	}
	if _, err := chain.InsertChain(blocks[:1]); err != nil {
		t.Fatal(err)
	}
	// Fail only the exact metadata key. State and canonical block reads must still work.
	db.setCapture(true)
	if proof {
		if got, err := rawdb.ReadProofHashWithError(db, digest); err != nil || !bytes.Equal(got, digest[:]) {
			t.Fatalf("parent proof receipt: got %x, err %v", got, err)
		}
	} else {
		rawdb.WriteSYSHash(db, blocks[0].NevmBlockConnect.Sysblockhash, 1)
	}
	db.setCapture(false)
	chain.hc.SYSHashCache.Purge()
	t.Run("prefetch-read-failure", func(t *testing.T) {
		for _, fault := range []error{errors.New("temporary metadata read failure"), nil} {
			scratch, err := chain.StateAt(blocks[0].Root(), blocks[0].Number(), blocks[0].Time())
			if err != nil {
				t.Fatal(err)
			}
			// SYSCOIN: each prefetch worker executes on an independent copy.
			// Check that a read was attempted even when that copy is discarded.
			before := db.reads.Load()
			db.setFault(fault)
			chain.prefetcher.Prefetch(blocks[1], scratch, chain.jumpDestCache, chain.precompileCache.PrefetchView(), vm.Config{}, nil, nil)
			db.setFault(nil)
			if db.reads.Load() == before {
				t.Fatalf("prefetch skipped the requested metadata key (fault %v)", fault)
			}
			if got := scratch.GetNonce(crypto.PubkeyToAddress(key.PublicKey)); got != 0 {
				t.Fatalf("prefetch mutated shared state: nonce %d (fault %v)", got, fault)
			}
			chain.hc.SYSHashCache.Purge()
		}
	})
	for _, mode := range []string{"valid", "read-failure", "read-before-transaction-failure"} {
		t.Run(mode, func(t *testing.T) {
			block := blocks[1]
			if mode == "read-before-transaction-failure" {
				txs := types.Transactions{newTx(0), newTx(2)}
				header := block.Header()
				header.TxHash = types.DeriveSha(txs, trie.NewStackTrie(nil))
				block = types.NewBlockWithHeader(header).WithBody(types.Body{Transactions: txs})
			}
			statedb, err := chain.StateAt(blocks[0].Root(), blocks[0].Number(), blocks[0].Time())
			if err != nil {
				t.Fatal(err)
			}
			localErr := errors.New("execution lookup unavailable")
			if mode != "valid" {
				db.setFault(localErr)
			}
			result, err := chain.processor.Process(t.Context(), block, statedb, chain.jumpDestCache, chain.precompileCache, vm.Config{}, nil, new(ProcessStats))
			db.setFault(nil)
			if mode == "valid" {
				if err != nil {
					t.Fatal(err)
				}
				if err := chain.validator.ValidateState(block, statedb, result, false, new(ValidateStats)); err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, localErr) || !strings.Contains(err.Error(), "execution chain read") {
				t.Fatalf("execution collector did not preserve local failure: %v", err)
			}
			assertInvalidBlockClass(t, err, false)
		})
	}
	pairClassificationBlock(blocks[1])
	localErr := errors.New("execution lookup unavailable")
	db.setFault(localErr)
	_, err = chain.InsertChain(blocks[1:])
	db.setFault(nil)
	if !errors.Is(err, localErr) || chain.CurrentBlock().Hash() != blocks[0].Hash() {
		t.Fatalf("import with unavailable execution metadata: head %v, err %v", chain.CurrentBlock().Hash(), err)
	}
	if got := rawdb.ReadAllBadBlocks(db); len(got) != 0 {
		t.Fatalf("local error recorded %d bad blocks", len(got))
	}
	if _, err := chain.InsertChain(blocks[1:]); err != nil || chain.CurrentBlock().Hash() != blocks[1].Hash() {
		t.Fatalf("same-block retry: head %v, err %v", chain.CurrentBlock().Hash(), err)
	}
}

func TestNEVMExecutionChainReadClassification(t *testing.T) {
	db := &classificationFaultDB{Database: &syscoinDurabilityDB{Database: rawdb.NewMemoryDatabase()}}
	t.Cleanup(func() { db.Close() })
	chain, _, _ := classificationChain(t, db, true)
	address, hash := common.HexToAddress("0x1234"), common.HexToHash("0x2345")
	rawdb.WriteSYSHash(db, string(hash.Bytes()), 1)
	rawdb.StoreNEVMAddress(db, address, []byte{0, 0, 0, 1})
	rawdb.WriteBTCCheckpointIndexByHash(db, hash, 1)
	rawdb.WriteBTCCheckpointHashByIndex(db, 1, hash)
	rawdb.WriteBTCCheckpointLastIndex(db, 1)
	chain.hc.BTCCheckpointLastIndex.Store(1)
	for name, read := range map[string]func(*executionChainContext){
		"sys":       func(c *executionChainContext) { c.ReadSYSHash(1) },
		"address":   func(c *executionChainContext) { c.GetNEVMAddress(address) },
		"btc-index": func(c *executionChainContext) { c.BTCCheckpointIndex(hash) },
		"btc-last":  func(c *executionChainContext) { c.ReadBTCCheckpointLastIndex() },
		"btc-hash":  func(c *executionChainContext) { c.ReadBTCCheckpointHashByIndex(1) },
		"data-hash": func(c *executionChainContext) { c.ReadDataHash(hash) },
	} {
		t.Run(name, func(t *testing.T) {
			context := &executionChainContext{HeaderChain: chain.hc}
			read(context)
			if context.err != nil {
				t.Fatalf("ordinary metadata read: %v", context.err)
			}
			readErr := errors.New("local metadata read unavailable")
			db.setFault(readErr)
			context = &executionChainContext{HeaderChain: chain.hc}
			read(context)
			db.setFault(nil)
			if !errors.Is(context.err, readErr) {
				t.Fatalf("read error not preserved: %v", context.err)
			}
			assertInvalidBlockClass(t, context.err, false)
		})
	}
	context := &executionChainContext{HeaderChain: chain.hc}
	context.ReadSYSHash(0) // An unpaired genesis is legitimate.
	if context.err != nil {
		t.Fatal(context.err)
	}
	context.GetHeader(common.HexToHash("0xdead"), 1)
	if context.err == nil {
		t.Fatal("missing execution header was ignored")
	}
	assertInvalidBlockClass(t, context.err, false)
	context = &executionChainContext{HeaderChain: chain.hc}
	context.ReadSYSHash(2)
	if context.err == nil {
		t.Fatal("missing active Syscoin pair was ignored")
	}
}

type classificationStateDatabase struct {
	state.Database
	readErr, updateErr error
}

type classificationStateReader struct {
	state.Reader
	err error
}

func (r *classificationStateReader) Account(common.Address) (*types.StateAccount, error) {
	return nil, r.err
}

func (db *classificationStateDatabase) Reader(root common.Hash) (state.Reader, error) {
	reader, err := db.Database.Reader(root)
	if err == nil && db.readErr != nil {
		reader = &classificationStateReader{Reader: reader, err: db.readErr}
	}
	return reader, err
}

type classificationStateTrie struct {
	state.Trie
	err error
}

func (tr *classificationStateTrie) UpdateAccount(common.Address, *types.StateAccount, int) error {
	return tr.err
}

func (db *classificationStateDatabase) OpenTrie(root common.Hash) (state.Trie, error) {
	tr, err := db.Database.OpenTrie(root)
	if err == nil && db.updateErr != nil {
		tr = &classificationStateTrie{Trie: tr, err: db.updateErr}
	}
	return tr, err
}

func TestNEVMStateLocalErrorsOverrideInvalidity(t *testing.T) {
	for _, duringRoot := range []bool{false, true} {
		name := "read"
		if duringRoot {
			name = "intermediate-root"
		}
		t.Run(name, func(t *testing.T) {
			localErr := errors.New("local state unavailable")
			db := &classificationStateDatabase{Database: state.NewDatabaseForTesting()}
			if duringRoot {
				db.updateErr = localErr
			} else {
				db.readErr = localErr
			}
			statedb, err := state.New(types.EmptyRootHash, db)
			if err != nil {
				t.Fatal(err)
			}
			statedb.SetNonce(common.HexToAddress("0x1234"), 1, tracing.NonceChangeUnspecified)
			block := types.NewBlockWithHeader(&types.Header{
				Number: big.NewInt(1), Root: common.HexToHash("0x1234"),
				TxHash: types.EmptyTxsHash, UncleHash: types.EmptyUncleHash, ReceiptHash: types.EmptyReceiptsHash,
			})
			validator := &BlockValidator{config: params.AllEthashProtocolChanges}
			err = validator.ValidateState(block, statedb, &ProcessResult{}, false, new(ValidateStats))
			if err == nil || !strings.Contains(err.Error(), localErr.Error()) {
				t.Fatalf("local state failure not propagated: %v", err)
			}
			assertInvalidBlockClass(t, err, false)
		})
	}
}

func TestNEVMTransactionErrorRequiresCommittedBody(t *testing.T) {
	db := &syscoinDurabilityDB{Database: rawdb.NewMemoryDatabase()}
	t.Cleanup(func() { db.Close() })
	chain, genesis, engine := classificationChain(t, db, true)
	genDB, blocks, _ := GenerateChainWithGenesis(genesis, engine, 1, nil)
	defer genDB.Close()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	tx := types.MustSignNewTx(key, types.LatestSigner(genesis.Config), &types.LegacyTx{
		Nonce: 1, To: &common.Address{}, Gas: 21000, GasPrice: big.NewInt(params.InitialBaseFee),
	})
	header := blocks[0].Header()
	header.TxHash = types.DeriveSha(types.Transactions{tx}, trie.NewStackTrie(nil))
	block := types.NewBlockWithHeader(header).WithBody(types.Body{Transactions: []*types.Transaction{tx}})
	for _, localFailure := range []bool{false, true} {
		stateDB := &classificationStateDatabase{Database: state.NewMPTDatabase(chain.triedb, chain.codedb).WithSnapshot(chain.snaps)}
		localErr := errors.New("account state read unavailable")
		if localFailure {
			stateDB.readErr = localErr
		}
		statedb, err := state.New(genesis.ToBlock().Root(), stateDB)
		if err != nil {
			t.Fatal(err)
		}
		_, err = chain.processor.Process(t.Context(), block, statedb, chain.jumpDestCache, chain.precompileCache, vm.Config{}, nil, new(ProcessStats))
		if err == nil {
			t.Fatal("expected transaction error")
		}
		assertInvalidBlockClass(t, err, !localFailure)
		if localFailure && !errors.Is(err, localErr) {
			t.Fatalf("local read error lost: %v", err)
		}
	}
	// The same transaction bytes attached to a different header commitment are
	// a replaceable payload error and must not receive the invalid-block marker.
	header.TxHash = types.EmptyTxsHash
	block = types.NewBlockWithHeader(header).WithBody(*block.Body())
	statedb, err := chain.StateAt(genesis.ToBlock().Root(), genesis.ToBlock().Number(), genesis.ToBlock().Time())
	if err != nil {
		t.Fatal(err)
	}
	_, err = chain.processor.Process(t.Context(), block, statedb, chain.jumpDestCache, chain.precompileCache, vm.Config{}, nil, new(ProcessStats))
	if err == nil {
		t.Fatal("expected transaction error")
	}
	assertInvalidBlockClass(t, err, false)
}
