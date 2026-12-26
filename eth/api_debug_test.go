// Copyright 2017 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package eth

import (
	"bytes"
	"context" // SYSCOIN
	"crypto/ecdsa"
	"errors" // SYSCOIN
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/davecgh/go-spew/spew"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/txpool/blobpool"
	"github.com/ethereum/go-ethereum/core/txpool/legacypool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"         // SYSCOIN
	"github.com/ethereum/go-ethereum/core/vm/program" // SYSCOIN
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/ethereum/go-ethereum/trie" // SYSCOIN
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/holiman/uint256"
	"github.com/stretchr/testify/assert"
)

var dumper = spew.ConfigState{Indent: "    "}

type Account struct {
	key  *ecdsa.PrivateKey
	addr common.Address
}

func newAccounts(n int) (accounts []Account) {
	for i := 0; i < n; i++ {
		key, _ := crypto.GenerateKey()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		accounts = append(accounts, Account{key: key, addr: addr})
	}
	slices.SortFunc(accounts, func(a, b Account) int { return a.addr.Cmp(b.addr) })
	return accounts
}

// newTestBlockChain creates a new test blockchain. OBS: After test is done, teardown must be
// invoked in order to release associated resources.
func newTestBlockChain(t *testing.T, n int, gspec *core.Genesis, generator func(i int, b *core.BlockGen)) *core.BlockChain {
	engine := ethash.NewFaker()
	// Generate blocks for testing
	_, blocks, _ := core.GenerateChainWithGenesis(gspec, engine, n, generator)

	// Import the canonical chain
	options := &core.BlockChainConfig{
		TrieCleanLimit: 256,
		TrieDirtyLimit: 256,
		TrieTimeLimit:  5 * time.Minute,
		SnapshotLimit:  0,
		Preimages:      true,
		ArchiveMode:    true, // Archive mode
	}
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), gspec, engine, options)
	if err != nil {
		t.Fatalf("failed to create tester chain: %v", err)
	}
	if n, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("block %d: failed to insert into chain: %v", n, err)
	}
	return chain
}

func accountRangeTest(t *testing.T, trie *state.Trie, statedb *state.StateDB, start common.Hash, requestedNum int, expectedNum int) state.Dump {
	result := statedb.RawDump(&state.DumpConfig{
		SkipCode:          true,
		SkipStorage:       true,
		OnlyWithAddresses: false,
		Start:             start.Bytes(),
		Max:               uint64(requestedNum),
	})

	if len(result.Accounts) != expectedNum {
		t.Fatalf("expected %d results, got %d", expectedNum, len(result.Accounts))
	}
	for addr, acc := range result.Accounts {
		if strings.HasSuffix(addr, "pre") || acc.Address == nil {
			t.Fatalf("account without prestate (address) returned: %v", addr)
		}
		if !statedb.Exist(*acc.Address) {
			t.Fatalf("account not found in state %s", acc.Address.Hex())
		}
	}
	return result
}

func TestAccountRange(t *testing.T) {
	t.Parallel()

	var (
		mdb     = rawdb.NewMemoryDatabase()
		statedb = state.NewDatabase(triedb.NewDatabase(mdb, &triedb.Config{Preimages: true}), nil)
		sdb, _  = state.New(types.EmptyRootHash, statedb)
		addrs   = [AccountRangeMaxResults * 2]common.Address{}
		m       = map[common.Address]bool{}
	)

	for i := range addrs {
		hash := common.HexToHash(fmt.Sprintf("%x", i))
		addr := common.BytesToAddress(crypto.Keccak256Hash(hash.Bytes()).Bytes())
		addrs[i] = addr
		sdb.SetBalance(addrs[i], uint256.NewInt(1), tracing.BalanceChangeUnspecified)
		if _, ok := m[addr]; ok {
			t.Fatalf("bad")
		} else {
			m[addr] = true
		}
	}
	root, _ := sdb.Commit(params.Rules{IsEIP158: true}, 0)
	sdb, _ = state.New(root, statedb)

	trie, err := statedb.OpenTrie(root)
	if err != nil {
		t.Fatal(err)
	}
	accountRangeTest(t, &trie, sdb, common.Hash{}, AccountRangeMaxResults/2, AccountRangeMaxResults/2)
	// test pagination
	firstResult := accountRangeTest(t, &trie, sdb, common.Hash{}, AccountRangeMaxResults, AccountRangeMaxResults)
	secondResult := accountRangeTest(t, &trie, sdb, common.BytesToHash(firstResult.Next), AccountRangeMaxResults, AccountRangeMaxResults)

	hList := make([]common.Hash, 0)
	for addr1, acc := range firstResult.Accounts {
		// If address is non-available, then it makes no sense to compare
		// them as they might be two different accounts.
		if acc.Address == nil {
			continue
		}
		if _, duplicate := secondResult.Accounts[addr1]; duplicate {
			t.Fatalf("pagination test failed:  results should not overlap")
		}
		hList = append(hList, crypto.Keccak256Hash(acc.Address.Bytes()))
	}
	// Test to see if it's possible to recover from the middle of the previous
	// set and get an even split between the first and second sets.
	slices.SortFunc(hList, common.Hash.Cmp)
	middleH := hList[AccountRangeMaxResults/2]
	middleResult := accountRangeTest(t, &trie, sdb, middleH, AccountRangeMaxResults, AccountRangeMaxResults)
	missing, infirst, insecond := 0, 0, 0
	for h := range middleResult.Accounts {
		if _, ok := firstResult.Accounts[h]; ok {
			infirst++
		} else if _, ok := secondResult.Accounts[h]; ok {
			insecond++
		} else {
			missing++
		}
	}
	if missing != 0 {
		t.Fatalf("%d hashes in the 'middle' set were neither in the first not the second set", missing)
	}
	if infirst != AccountRangeMaxResults/2 {
		t.Fatalf("Imbalance in the number of first-test results: %d != %d", infirst, AccountRangeMaxResults/2)
	}
	if insecond != AccountRangeMaxResults/2 {
		t.Fatalf("Imbalance in the number of second-test results: %d != %d", insecond, AccountRangeMaxResults/2)
	}
}

func TestEmptyAccountRange(t *testing.T) {
	t.Parallel()

	var (
		statedb = state.NewDatabaseForTesting()
		st, _   = state.New(types.EmptyRootHash, statedb)
	)
	// Commit(although nothing to flush) and re-init the statedb
	st.Commit(params.Rules{IsEIP158: true}, 0)
	st, _ = state.New(types.EmptyRootHash, statedb)

	results := st.RawDump(&state.DumpConfig{
		SkipCode:          true,
		SkipStorage:       true,
		OnlyWithAddresses: true,
		Max:               uint64(AccountRangeMaxResults),
	})
	if bytes.Equal(results.Next, (common.Hash{}).Bytes()) {
		t.Fatalf("Empty results should not return a second page")
	}
	if len(results.Accounts) != 0 {
		t.Fatalf("Empty state should not return addresses: %v", results.Accounts)
	}
}

func TestStorageRangeAt(t *testing.T) {
	t.Parallel()

	// Create a state where account 0x010000... has a few storage entries.
	var (
		mdb    = rawdb.NewMemoryDatabase()
		tdb    = triedb.NewDatabase(mdb, &triedb.Config{Preimages: true})
		db     = state.NewDatabase(tdb, nil)
		sdb, _ = state.New(types.EmptyRootHash, db)
		addr   = common.Address{0x01}
		keys   = []common.Hash{ // hashes of Keys of storage
			common.HexToHash("340dd630ad21bf010b4e676dbfa9ba9a02175262d1fa356232cfde6cb5b47ef2"),
			common.HexToHash("426fcb404ab2d5d8e61a3d918108006bbb0a9be65e92235bb10eefbdb6dcd053"),
			common.HexToHash("48078cfed56339ea54962e72c37c7f588fc4f8e5bc173827ba75cb10a63a96a5"),
			common.HexToHash("5723d2c3a83af9b735e3b7f21531e5623d183a9095a56604ead41f3582fdfb75"),
		}
		storage = storageMap{
			keys[0]: {Key: &common.Hash{0x02}, Value: common.Hash{0x01}},
			keys[1]: {Key: &common.Hash{0x04}, Value: common.Hash{0x02}},
			keys[2]: {Key: &common.Hash{0x01}, Value: common.Hash{0x03}},
			keys[3]: {Key: &common.Hash{0x03}, Value: common.Hash{0x04}},
		}
	)
	for _, entry := range storage {
		sdb.SetState(addr, *entry.Key, entry.Value)
	}
	root, _ := sdb.Commit(params.Rules{}, 0)
	sdb, _ = state.New(root, db)

	// Check a few combinations of limit and start/end.
	tests := []struct {
		start []byte
		limit int
		want  StorageRangeResult
	}{
		{
			start: []byte{}, limit: 0,
			want: StorageRangeResult{storageMap{}, &keys[0]},
		},
		{
			start: []byte{}, limit: 100,
			want: StorageRangeResult{storage, nil},
		},
		{
			start: []byte{}, limit: 2,
			want: StorageRangeResult{storageMap{keys[0]: storage[keys[0]], keys[1]: storage[keys[1]]}, &keys[2]},
		},
		{
			start: []byte{0x00}, limit: 4,
			want: StorageRangeResult{storage, nil},
		},
		{
			start: []byte{0x40}, limit: 2,
			want: StorageRangeResult{storageMap{keys[1]: storage[keys[1]], keys[2]: storage[keys[2]]}, &keys[3]},
		},
	}
	for _, test := range tests {
		result, err := storageRangeAt(sdb, addr, test.start, test.limit) // SYSCOIN: derive the storage trie from the replayed state.
		if err != nil {
			t.Error(err)
		}
		if !reflect.DeepEqual(result, test.want) {
			t.Fatalf("wrong result for range %#x.., limit %d:\ngot %s\nwant %s",
				test.start, test.limit, dumper.Sdump(result), dumper.Sdump(&test.want))
		}
	}
}

func TestGetModifiedAccounts(t *testing.T) {
	t.Parallel()

	// Initialize test accounts
	accounts := newAccounts(4)
	genesis := &core.Genesis{
		Config: params.TestChainConfig,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(params.Ether)},
			accounts[1].addr: {Balance: big.NewInt(params.Ether)},
			accounts[2].addr: {Balance: big.NewInt(params.Ether)},
			accounts[3].addr: {Balance: big.NewInt(params.Ether)},
		},
	}
	genBlocks := 1
	signer := types.HomesteadSigner{}
	blockChain := newTestBlockChain(t, genBlocks, genesis, func(_ int, b *core.BlockGen) {
		// Transfer from account[0] to account[1]
		//    value: 1000 wei
		//    fee:   0 wei
		for _, account := range accounts[:3] {
			tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
				Nonce:    0,
				To:       &accounts[3].addr,
				Value:    big.NewInt(1000),
				Gas:      params.TxGas,
				GasPrice: b.BaseFee(),
				Data:     nil}),
				signer, account.key)
			b.AddTx(tx)
		}
	})
	defer blockChain.Stop()

	// Create a debug API instance.
	api := NewDebugAPI(&Ethereum{blockchain: blockChain})

	// Test GetModifiedAccountsByNumber
	t.Run("GetModifiedAccountsByNumber", func(t *testing.T) {
		addrs, err := api.GetModifiedAccountsByNumber(uint64(genBlocks), nil)
		assert.NoError(t, err)
		assert.Len(t, addrs, len(accounts)+1) // +1 for the coinbase
		for _, account := range accounts {
			if !slices.Contains(addrs, account.addr) {
				t.Fatalf("account %s not found in modified accounts", account.addr.Hex())
			}
		}
	})

	// Test GetModifiedAccountsByHash
	t.Run("GetModifiedAccountsByHash", func(t *testing.T) {
		header := blockChain.GetHeaderByNumber(uint64(genBlocks))
		addrs, err := api.GetModifiedAccountsByHash(header.Hash(), nil)
		assert.NoError(t, err)
		assert.Len(t, addrs, len(accounts)+1) // +1 for the coinbase
		for _, account := range accounts {
			if !slices.Contains(addrs, account.addr) {
				t.Fatalf("account %s not found in modified accounts", account.addr.Hex())
			}
		}
	})
}

// TestExecutionWitnessMissingBlock ensures that debug_executionWitness returns
// an error, rather than panicking, when the requested block does not exist.
// BlockByNumberOrHash returns a nil block without an error for an unknown hash,
// which previously caused a nil pointer dereference.
func TestExecutionWitnessMissingBlock(t *testing.T) {
	t.Parallel()

	accounts := newAccounts(1)
	genesis := &core.Genesis{
		Config: params.TestChainConfig,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(params.Ether)},
		},
	}
	blockChain := newTestBlockChain(t, 1, genesis, func(_ int, _ *core.BlockGen) {})
	defer blockChain.Stop()

	eth := &Ethereum{blockchain: blockChain}
	eth.APIBackend = &EthAPIBackend{eth: eth}
	api := NewDebugAPI(eth)

	// A hash that does not correspond to any known block. This makes
	// BlockByNumberOrHash return (nil, nil).
	missing := rpc.BlockNumberOrHashWithHash(common.HexToHash("0xdeadbeef"), false)
	_, err := api.ExecutionWitness(missing)
	assert.Error(t, err, "expected an error for a missing block, got nil")
}

func TestDebugAPI_ClearTxpool(t *testing.T) {
	// Create test key and genesis
	testKey, _ := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	testAddress := crypto.PubkeyToAddress(testKey.PublicKey)
	testFunds := big.NewInt(1000_000_000_000_000)
	testGspec := &core.Genesis{
		Config: params.MergedTestChainConfig,
		Alloc: types.GenesisAlloc{
			testAddress: {Balance: testFunds},
		},
		Difficulty: common.Big0,
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}
	testSigner := types.LatestSignerForChainID(testGspec.Config.ChainID)

	// Initialize backend
	db := rawdb.NewMemoryDatabase()
	engine := beacon.New(ethash.NewFaker())
	chain, _ := core.NewBlockChain(db, testGspec, engine, nil)

	txconfig := legacypool.DefaultConfig
	txconfig.Journal = "" // Don't litter the disk with test journals

	blobPool := blobpool.New(blobpool.Config{Datadir: ""}, chain, nil)
	legacyPool := legacypool.New(txconfig, chain)
	pool, _ := txpool.New(txconfig.PriceLimit, chain, []txpool.SubPool{legacyPool, blobPool})

	eth := &Ethereum{
		blockchain: chain,
		txPool:     pool,
	}

	// Create debug API
	api := NewDebugAPI(eth)

	// Create and add a test transaction
	tx := types.NewTransaction(0, common.Address{1}, big.NewInt(1000), params.TxGas, big.NewInt(params.InitialBaseFee), nil)
	signedTx, err := types.SignTx(tx, testSigner, testKey)
	if err != nil {
		t.Fatalf("Failed to sign transaction: %v", err)
	}

	// Add transaction to pool
	errs := pool.Add([]*types.Transaction{signedTx}, true)
	if errs[0] != nil {
		t.Logf("Note: Transaction addition returned: %v (this may be expected)", errs[0])
	}

	// Verify we tried to add a transaction
	t.Logf("Transaction added to pool from: %s", testAddress.Hex())

	// Clear the transaction pool
	err = api.ClearTxpool()
	if err != nil {
		t.Fatalf("ClearTxpool failed: %v", err)
	}

	// Verify the pool is empty after clear
	pool.Sync()
	pending, _ := pool.Pending(txpool.PendingFilter{})
	if len(pending) > 0 {
		t.Errorf("Expected empty pool after clear, but found %d accounts with pending transactions", len(pending))
	}

	t.Log("Successfully cleared transaction pool")
}

// SYSCOIN BEGIN: Storage range regressions for transaction replay, journal rollback, and read failures.
func TestStorageRangeAtTransactionPrefix(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	addr := common.Address{1}
	existingAddr := common.Address{2}
	slot := common.Hash{}
	parentValue := common.BigToHash(big.NewInt(7))
	slotHash := crypto.Keccak256Hash(slot[:])
	code := program.New().Push(0).Op(vm.CALLDATALOAD).Push(0).Op(vm.SSTORE, vm.STOP).Bytes()
	genesis := &core.Genesis{Config: params.AllEthashProtocolChanges, GasLimit: 5_000_000, Alloc: types.GenesisAlloc{
		crypto.PubkeyToAddress(key.PublicKey): {Balance: big.NewInt(params.Ether)},
		addr:                                  {Code: code},
		existingAddr:                          {Code: code, Storage: map[common.Hash]common.Hash{slot: parentValue}},
	}}
	engine := ethash.NewFaker()
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 1, func(_ int, b *core.BlockGen) {
		for index, op := range []struct {
			to    common.Address
			value int64
		}{{addr, 1}, {addr, 2}, {addr, 0}, {addr, 3}, {existingAddr, 9}} {
			b.AddTx(types.MustSignNewTx(key, b.Signer(), &types.LegacyTx{
				Nonce: uint64(index), To: &op.to, Gas: 100_000, GasPrice: big.NewInt(params.InitialBaseFee),
				Data: common.BigToHash(big.NewInt(op.value)).Bytes(),
			}))
		}
	})
	defer genDB.Close()
	for _, scheme := range []string{rawdb.HashScheme, rawdb.PathScheme} {
		t.Run(scheme, func(t *testing.T) {
			db := rawdb.NewMemoryDatabase()
			defer db.Close()
			chain, err := core.NewBlockChain(db, genesis, engine, core.DefaultConfig().WithStateScheme(scheme))
			if err != nil {
				t.Fatal(err)
			}
			defer chain.Stop()
			if _, err := chain.InsertChain(blocks); err != nil {
				t.Fatal(err)
			}
			eth := &Ethereum{blockchain: chain, chainDb: db, engine: engine}
			eth.APIBackend = &EthAPIBackend{eth: eth}
			api := NewDebugAPI(eth)
			ref := rpc.BlockNumberOrHashWithHash(blocks[0].Hash(), true)
			// Its storage differs at block end, so pathdb must open the parent root.
			prior, err := api.StorageRangeAt(context.Background(), ref, 0, existingAddr, nil, 4)
			if err != nil || len(prior.Storage) != 1 || prior.Storage[slotHash].Value != parentValue {
				t.Fatalf("parent storage: result %+v, err %v", prior, err)
			}
			for index, value := range []int64{0, 1, 2, 0, 3} {
				result, err := api.StorageRangeAt(context.Background(), ref, index, addr, nil, 4)
				if err != nil {
					t.Fatal(err)
				}
				if value == 0 {
					if len(result.Storage) != 0 || result.NextKey != nil {
						t.Fatalf("index %d: expected empty storage, got %+v", index, result)
					}
				} else if len(result.Storage) != 1 || result.Storage[slotHash].Value != common.BigToHash(big.NewInt(value)) || result.NextKey != nil {
					t.Fatalf("index %d: expected slot value %d, got %+v", index, value, result)
				}
			}
			for _, tc := range []struct {
				block *types.Block
				value common.Hash
			}{
				{chain.Genesis(), common.Hash{}},
				{blocks[0], common.BigToHash(big.NewInt(3))},
			} {
				s, err := chain.StateAt(tc.block.Root(), tc.block.Number(), tc.block.Time())
				if err != nil {
					t.Fatal(err)
				}
				if got := s.GetState(addr, slot); got != tc.value || s.Error() != nil {
					t.Fatalf("persisted state changed: value %x, err %v", got, s.Error())
				}
			}
		})
	}
}

func TestStorageRangeAtPreservesJournal(t *testing.T) {
	s, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatal(err)
	}
	addr, slot := common.Address{1}, common.Hash{1}
	s.SetState(addr, slot, common.Hash{1})
	s.Finalise(params.Rules{})
	snapshot := s.Snapshot()
	s.SetState(addr, slot, common.Hash{2})
	check := func(want common.Hash) {
		t.Helper()
		result, err := storageRangeAt(s, addr, nil, 1)
		if err != nil || result.Storage[crypto.Keccak256Hash(slot[:])].Value != want {
			t.Fatalf("want value %x, got %+v, err %v", want, result, err)
		}
	}
	check(common.Hash{2})
	s.RevertToSnapshot(snapshot)
	check(common.Hash{1})
}

func TestStorageRangeAtReadFailures(t *testing.T) {
	disk := &disconnectTestDB{Database: rawdb.NewMemoryDatabase()}
	defer disk.Close()
	triedb := triedb.NewDatabase(disk, triedb.HashDefaults)
	defer triedb.Close()
	db := state.NewDatabase(triedb, nil)
	s, err := state.New(types.EmptyRootHash, db)
	if err != nil {
		t.Fatal(err)
	}
	addr := common.Address{1}
	s.SetNonce(common.Address{2}, 1, tracing.NonceChangeUnspecified)
	for i := byte(1); i <= 4; i++ {
		s.SetState(addr, common.Hash{i}, common.Hash{i})
	}
	root, err := s.Commit(params.Rules{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := triedb.Commit(root, false); err != nil {
		t.Fatal(err)
	}
	s, err = state.New(root, db)
	if err != nil {
		t.Fatal(err)
	}
	storage, err := s.StorageTrieForIteration(addr)
	if err != nil {
		t.Fatal(err)
	}
	// StateDB opens its account trie lazily. Inspect the committed root
	// directly so fault injection does not depend on earlier account writes.
	accounts, err := db.OpenTrie(root)
	if err != nil {
		t.Fatal(err)
	}
	accountKey := crypto.Keccak256Hash(addr.Bytes())
	for _, tc := range []struct {
		name string
		tr   state.Trie
		key  []byte
	}{
		{"account", accounts, accountKey.Bytes()},
		{"storage-lookahead", storage, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			it, err := tc.tr.NodeIterator(nil)
			if err != nil {
				t.Fatal(err)
			}
			var child common.Hash
			for it.Next(true) {
				if it.Leaf() && (tc.key == nil || bytes.Equal(it.LeafKey(), tc.key)) {
					child = it.Parent() // For storage, fail the fourth leaf while paginating.
				}
			}
			if err := it.Error(); err != nil || child == (common.Hash{}) || child == tc.tr.Hash() {
				t.Fatalf("expected a stored child node, got %x, err %v", child, err)
			}
			view, err := state.New(root, db)
			if err != nil {
				t.Fatal(err)
			}
			disk.readMu.Lock()
			disk.readKey, disk.readErr = child.Bytes(), errors.New("state read unavailable")
			disk.readMu.Unlock()
			result, err := storageRangeAt(view, addr, nil, 3)
			disk.readMu.Lock()
			disk.readKey = nil
			disk.readMu.Unlock()
			var missing *trie.MissingNodeError
			if result.Storage != nil || result.NextKey != nil || !errors.As(err, &missing) || missing.NodeHash != child {
				t.Fatalf("failed read returned result %+v, err %v", result, err)
			}
		})
	}
}

// SYSCOIN END: Storage range regressions.

// SYSCOIN BEGIN: Debug account RPC regressions.
func TestAccountRangeCanonicalHash(t *testing.T) {
	eth, genesis, engine := newNEVMPairTestEthereum(t, true)
	eth.APIBackend = &EthAPIBackend{eth: eth}
	api := NewDebugAPI(eth)
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 1, nil)
	defer genDB.Close()
	block := blocks[0]
	sysHash := common.HexToHash("0x42")
	if err := eth.AddBlock(makeNEVMConnect(block, sysHash.Bytes())); err != nil {
		t.Fatal(err)
	}
	query := func(requireCanonical bool) (state.Dump, error) {
		return api.AccountRange(rpc.BlockNumberOrHashWithHash(block.Hash(), requireCanonical), nil, 1, true, true, true)
	}
	before, err := query(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := eth.DeleteBlock(makeNEVMDisconnect(sysHash.Bytes())); err != nil {
		t.Fatal(err)
	}
	if _, err := query(true); err == nil || err.Error() != "hash is not currently canonical" {
		t.Fatalf("canonical lookup after disconnect returned %v", err)
	}
	after, err := query(false)
	if err != nil || after.Root != before.Root {
		t.Fatalf("side-chain lookup returned root %s, want %s, err %v", after.Root, before.Root, err)
	}
}

func TestModifiedAccountsIncludesDeletedAccounts(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)
	removed, added, unchanged := common.Address{1}, common.Address{2}, common.Address{3}
	// Under the pre-Cancun rules the contract disappears and its balance creates the beneficiary.
	code := program.New().Push(added.Bytes()).Op(vm.SELFDESTRUCT).Bytes()
	genesis := &core.Genesis{Config: params.AllEthashProtocolChanges, GasLimit: 5_000_000, Alloc: types.GenesisAlloc{
		sender:    {Balance: big.NewInt(params.Ether)},
		removed:   {Code: code, Balance: big.NewInt(1)},
		unchanged: {Balance: big.NewInt(1)},
	}}
	engine := ethash.NewFaker()
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 1, func(_ int, b *core.BlockGen) {
		b.AddTx(types.MustSignNewTx(key, b.Signer(), &types.LegacyTx{
			To: &removed, Gas: 100_000, GasPrice: big.NewInt(params.InitialBaseFee),
		}))
	})
	defer genDB.Close()
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	cache := core.DefaultConfig().WithStateScheme(rawdb.HashScheme)
	cache.Preimages = true
	chain, err := core.NewBlockChain(db, genesis, engine, cache)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatal(err)
	}
	api := NewDebugAPI(&Ethereum{blockchain: chain})
	block := blocks[0]
	want := []common.Address{sender, block.Coinbase(), added, removed}
	slices.SortFunc(want, func(a, b common.Address) int {
		return crypto.Keccak256Hash(a.Bytes()).Cmp(crypto.Keccak256Hash(b.Bytes()))
	})
	byNumber, err := api.GetModifiedAccountsByNumber(block.NumberU64(), nil)
	if err != nil || !slices.Equal(byNumber, want) {
		t.Fatalf("number lookup returned %v, want %v, err %v", byNumber, want, err)
	}
	byHash, err := api.GetModifiedAccountsByHash(block.Hash(), nil)
	if err != nil || !slices.Equal(byHash, want) {
		t.Fatalf("hash lookup returned %v, want %v, err %v", byHash, want, err)
	}
}

// SYSCOIN END: Debug account RPC regressions.

// SYSCOIN: the build and import replays in debug_replayBadBlock must both
// include the scheduled vault migration before executing transactions.
func TestSyscoinDebugReplayVaultMigration(t *testing.T) {
	config := *params.AllEthashProtocolChanges
	config.SyscoinBlock, config.NexusBlock = big.NewInt(0), big.NewInt(0)
	config.VaultMigrationBlock, config.VaultManagerV2 = big.NewInt(1), common.HexToAddress("0x1234")
	genesis := &core.Genesis{Config: &config, GasLimit: 5_000_000, Alloc: types.GenesisAlloc{params.VaultManager: {Balance: big.NewInt(42)}}}
	engine := ethash.NewFaker()
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 1, nil)
	defer genDB.Close()
	db := newNEVMTestMemoryDatabase()
	defer db.Close()
	chain, err := core.NewBlockChain(db, genesis, engine, core.DefaultConfig().WithStateScheme(rawdb.HashScheme))
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	block := blocks[0]
	if err := rawdb.WriteBadBlock(db, block); err != nil {
		t.Fatal(err)
	}
	api := NewDebugAPI(&Ethereum{chainDb: db, blockchain: chain, engine: engine})
	result, err := api.ReplayBadBlock(t.Context(), block.Hash())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"buildStateRoot", "importStateRoot"} {
		if result[key] != block.Root() {
			t.Fatalf("%s = %v, want %s", key, result[key], block.Root())
		}
	}
}
