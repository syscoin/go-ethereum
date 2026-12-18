package eth

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/core/vm/program"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/eth/tracers"
	"github.com/ethereum/go-ethereum/internal/ethapi"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

// A read may span many EVM steps, but must not keep canonical imports waiting.
// These hooks stop the RPC after header selection or inside its metadata read,
// allowing a complete canonical update before execution resumes.
type syscoinRPCPausedBackend struct {
	*EthAPIBackend
	afterHeader    func()
	beforeMetadata func()
}

func (b *syscoinRPCPausedBackend) StateAndHeaderByNumberOrHash(ctx context.Context, number rpc.BlockNumberOrHash) (*state.StateDB, *types.Header, error) {
	state, header, err := b.EthAPIBackend.StateAndHeaderByNumberOrHash(ctx, number)
	if err == nil && b.afterHeader != nil {
		b.afterHeader()
	}
	return state, header, err
}

func (b *syscoinRPCPausedBackend) ReadDataHashAt(ctx context.Context, number uint64, block, hash common.Hash) ([]byte, error) {
	if b.beforeMetadata != nil {
		b.beforeMetadata()
	}
	return b.EthAPIBackend.ReadDataHashAt(ctx, number, block, hash)
}

func (b *syscoinRPCPausedBackend) GetNEVMAddress(ctx context.Context, address common.Address) ([]byte, error) {
	if b.beforeMetadata != nil {
		b.beforeMetadata()
	}
	return b.EthAPIBackend.GetNEVMAddress(ctx, address)
}

func (b *syscoinRPCPausedBackend) ReadBTCCheckpointLastIndexAt(ctx context.Context, number uint64, block common.Hash) (uint64, error) {
	if b.beforeMetadata != nil {
		b.beforeMetadata()
	}
	return b.EthAPIBackend.ReadBTCCheckpointLastIndexAt(ctx, number, block)
}

type syscoinRPCFixture struct {
	eth     *Ethereum
	backend *EthAPIBackend
	db      *disconnectTestDB
	block   *types.Block
	next    *types.Block
	da      common.Hash
	address common.Address
}

func newSyscoinRPCFixture(t *testing.T, scheme, operation string) *syscoinRPCFixture {
	t.Helper()
	config := *params.AllEthashProtocolChanges
	config.SyscoinBlock, config.NexusBlock = big.NewInt(0), big.NewInt(0)
	genesis := &core.Genesis{Config: &config, BaseFee: big.NewInt(params.InitialBaseFee), GasLimit: 5_000_000}
	engine := ethash.NewFaker()
	db := &disconnectTestDB{Database: newNEVMTestMemoryDatabase()}
	chain, err := core.NewBlockChain(db, genesis, engine, core.DefaultConfig().WithStateScheme(scheme))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { chain.Stop(); db.Close() })
	// SYSCOIN: publication gates and write faults observe canonical mutations,
	// after the one-time storage baseline has completed.
	if err := chain.SyncSyscoinPair(0, common.Hash{}.Bytes()); err != nil {
		t.Fatal(err)
	}
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 2, nil)
	t.Cleanup(func() { genDB.Close() })
	f := &syscoinRPCFixture{
		eth: &Ethereum{blockchain: chain, chainDb: db, engine: engine}, db: db, block: blocks[0], next: blocks[1],
		da: common.HexToHash("0x1234"), address: common.HexToAddress("0x3456"),
	}
	f.backend = &EthAPIBackend{eth: f.eth}
	connect := makeNEVMConnect(f.block, bytes.Repeat([]byte{0x45}, common.HashLength))
	connect.VersionHashes = []*common.Hash{&f.da}
	connect.BTCPrevHash = common.HexToHash("0x2345")
	connect.Diff.AddedMNNEVM = []wire.NEVMAddressEntry{{Address: f.address.Bytes(), CollateralHeight: 12}}
	f.block.NevmBlockConnect = connect
	if operation != "connect" {
		if _, err := chain.InsertChain(blocks[:1]); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *syscoinRPCFixture) mutate(operation string) error {
	switch operation {
	case "connect":
		_, err := f.eth.blockchain.InsertChain(types.Blocks{f.block})
		return err
	case "disconnect":
		disconnect := makeNEVMDisconnect([]byte(f.block.NevmBlockConnect.Sysblockhash))
		disconnect.Diff.RemovedMNNEVM = []wire.NEVMRemoveEntry{{Address: f.address.Bytes()}}
		return f.eth.DeleteBlock(disconnect)
	default:
		return f.eth.blockchain.SetHead(0)
	}
}

func (f *syscoinRPCFixture) call(backend ethapi.Backend, metadata string) (*core.ExecutionResult, error) {
	var address common.Address
	var input hexutil.Bytes
	switch metadata {
	case "da":
		address, input = common.BytesToAddress([]byte{0x63}), f.da.Bytes()
	case "address":
		address, input = common.BytesToAddress([]byte{0x62}), f.address.Bytes()
	default:
		address = common.BytesToAddress([]byte{0x65})
	}
	gas := hexutil.Uint64(1_000_000)
	return ethapi.DoCall(context.Background(), backend, ethapi.TransactionArgs{To: &address, Input: &input, Gas: &gas},
		rpc.BlockNumberOrHashWithNumber(rpc.LatestBlockNumber), nil, nil, 5*time.Second, uint64(gas))
}

func (f *syscoinRPCFixture) checkCall(t *testing.T, metadata string) {
	t.Helper()
	result, err := f.call(f.backend, metadata)
	if err != nil || result == nil || result.Err != nil {
		t.Fatalf("stable %s call: result=%v err=%v", metadata, result, err)
	}
	var want []byte
	switch metadata {
	case "da":
		want = rawdb.ReadDataHash(f.db, f.da)
	case "address":
		want = common.LeftPadBytes(rawdb.GetNEVMAddress(f.db, f.address), 32)
	default:
		want = make([]byte, 32)
		binary.BigEndian.PutUint64(want[24:], rawdb.ReadBTCCheckpointLastIndex(f.db))
	}
	if !bytes.Equal(result.Return(), want) {
		t.Fatalf("stable %s call returned %x, want %x", metadata, result.Return(), want)
	}
}

func syscoinRPCWait(t *testing.T, ready <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestSyscoinRPCCanonicalChangeInvalidatesCall(t *testing.T) {
	for _, scheme := range []string{rawdb.HashScheme, rawdb.PathScheme} {
		for _, operation := range []string{"connect", "disconnect", "sethead"} {
			for _, metadata := range []string{"da", "address", "btc"} {
				for _, pauseAt := range []string{"header", "metadata"} {
					t.Run(scheme+"/"+operation+"/"+metadata+"/"+pauseAt, func(t *testing.T) {
						f := newSyscoinRPCFixture(t, scheme, operation)
						f.checkCall(t, metadata) // Include already-warm metadata caches.
						paused, resume := make(chan struct{}), make(chan struct{})
						var release sync.Once
						defer release.Do(func() { close(resume) })
						hook := func() { close(paused); <-resume }
						backend := &syscoinRPCPausedBackend{EthAPIBackend: f.backend}
						if pauseAt == "header" {
							backend.afterHeader = hook
						} else {
							backend.beforeMetadata = hook
						}
						type response struct {
							result *core.ExecutionResult
							err    error
						}
						called := make(chan response, 1)
						go func() { result, err := f.call(backend, metadata); called <- response{result, err} }()
						syscoinRPCWait(t, paused, "paused RPC")
						updated := make(chan error, 1)
						go func() { updated <- f.mutate(operation) }()
						select {
						case err := <-updated:
							if err != nil {
								t.Fatal(err)
							}
						case <-time.After(5 * time.Second):
							t.Fatal("paused RPC prevented canonical update")
						}
						release.Do(func() { close(resume) })
						select {
						case got := <-called:
							if got.result != nil || !errors.Is(got.err, core.ErrSyscoinMetadataChanged) {
								t.Fatalf("mixed-generation call returned result=%v err=%v", got.result, got.err)
							}
						case <-time.After(5 * time.Second):
							t.Fatal("RPC did not finish after canonical update")
						}
						f.checkCall(t, metadata)
					})
				}
			}
		}
	}
}

func TestNEVMAddressAtSelectedBlock(t *testing.T) {
	for _, scheme := range []string{rawdb.HashScheme, rawdb.PathScheme} {
		t.Run(scheme, func(t *testing.T) {
			f := newSyscoinRPCFixture(t, scheme, "connect")
			chain := f.eth.blockchain
			addr := common.HexToAddress("0x62")
			input := hexutil.Bytes(f.address[:])
			check := func(at rpc.BlockNumberOrHash, want uint64) {
				t.Helper()
				gas := hexutil.Uint64(100000)
				r, err := ethapi.DoCall(context.Background(), f.backend, ethapi.TransactionArgs{To: &addr, Input: &input, Gas: &gas}, at, nil, nil, 5*time.Second, uint64(gas))
				if err != nil || r == nil || r.Err != nil || !bytes.Equal(r.Return(), common.BigToHash(new(big.Int).SetUint64(want)).Bytes()) {
					t.Fatalf("address at %v: got %v, %v, want %d", at, r, err, want)
				}
			}
			for i := 0; i < 2; i++ {
				if err := f.mutate("connect"); err != nil {
					t.Fatal(err)
				}
				check(rpc.BlockNumberOrHashWithNumber(0), 0)
				check(rpc.BlockNumberOrHashWithHash(chain.Genesis().Hash(), true), 0)
				check(rpc.BlockNumberOrHashWithNumber(1), 12)
				for _, replay := range []core.ChainContext{ethapi.NewReplayChainContext(context.Background(), f.backend), core.NewBlockBuildChainContext(chain)} {
					evm := core.NewEVMBlockContext(f.block.Header(), replay, nil)
					if got := evm.GetNEVMAddress(f.address); len(got) != 0 || evm.MetadataReadError() != nil {
						t.Fatalf("in-block address from %T: %x, %v", replay, got, evm.MetadataReadError())
					}
				}
				if err := f.mutate("disconnect"); err != nil {
					t.Fatal(err)
				}
				check(rpc.BlockNumberOrHashWithNumber(rpc.LatestBlockNumber), 0)
			}
			if err := f.mutate("connect"); err != nil {
				t.Fatal(err)
			}
			if err := chain.SetSyscoinFinality(1, []byte(f.block.NevmBlockConnect.Sysblockhash)); err != nil {
				t.Fatal(err)
			}
			pair := makeNEVMConnect(f.next, f.next.Hash().Bytes())
			pair.Diff.RemovedMNNEVM = []wire.NEVMRemoveEntry{{Address: f.address.Bytes()}}
			f.next.NevmBlockConnect = pair
			if _, err := chain.InsertChain(types.Blocks{f.next}); err != nil {
				t.Fatal(err)
			}
			check(rpc.BlockNumberOrHashWithNumber(rpc.LatestBlockNumber), 0)
			check(rpc.BlockNumberOrHashWithNumber(rpc.FinalizedBlockNumber), 12)
			check(rpc.BlockNumberOrHashWithHash(f.block.Hash(), true), 12)
			check(rpc.BlockNumberOrHashWithNumber(0), 0)
			if err := rawdb.DeleteNEVMAddressUndo(f.db, 2); err != nil {
				t.Fatal(err)
			}
			gas := hexutil.Uint64(100000)
			_, err := ethapi.DoCall(t.Context(), f.backend, ethapi.TransactionArgs{To: &addr, Input: &input, Gas: &gas}, rpc.BlockNumberOrHashWithNumber(rpc.FinalizedBlockNumber), nil, nil, 5*time.Second, uint64(gas))
			if err == nil || !strings.Contains(err.Error(), "NEVM address undo") {
				t.Fatalf("missing history returned %v", err)
			}
			check(rpc.BlockNumberOrHashWithNumber(rpc.LatestBlockNumber), 0)
		})
	}
}

func TestHistoricalReplayVerifiesStateRoot(t *testing.T) {
	config := *params.AllEthashProtocolChanges
	config.SyscoinBlock, config.NexusBlock = big.NewInt(0), big.NewInt(0)
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	reader := common.HexToAddress("0x7777")
	mn := common.HexToAddress("0x3456")
	// Store the result of the NEVM address lookup in slot zero.
	code := program.New().Mstore(mn.Bytes(), 0).StaticCall(nil, 0x62, 0, len(mn), 32, 32).
		Op(vm.POP).Push(32).Op(vm.MLOAD).Push(0).Op(vm.SSTORE, vm.STOP).Bytes()
	genesis := &core.Genesis{Config: &config, BaseFee: big.NewInt(params.InitialBaseFee), GasLimit: 5_000_000,
		Alloc: types.GenesisAlloc{crypto.PubkeyToAddress(key.PublicKey): {Balance: big.NewInt(params.Ether)}, reader: {Code: code}},
	}
	db := newNEVMTestMemoryDatabase()
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(db, genesis, engine, core.DefaultConfig().WithStateScheme(rawdb.HashScheme))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { chain.Stop(); db.Close() })
	backend := &EthAPIBackend{eth: &Ethereum{blockchain: chain, chainDb: db, engine: engine}}
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 2, func(i int, b *core.BlockGen) {
		if i == 0 {
			b.AddTxWithChain(chain, types.MustSignNewTx(key, b.Signer(), &types.LegacyTx{To: &reader, Gas: 200_000, GasPrice: big.NewInt(params.InitialBaseFee)}))
		}
	})
	t.Cleanup(func() { genDB.Close() })
	for _, block := range blocks {
		block.NevmBlockConnect = makeNEVMConnect(block, block.Hash().Bytes())
	}
	blocks[1].NevmBlockConnect.Diff.AddedMNNEVM = []wire.NEVMAddressEntry{{Address: mn.Bytes(), CollateralHeight: 12}}
	if _, err := chain.InsertChain(blocks[:1]); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	base, releaseBase, err := backend.StateAtBlock(ctx, chain.Genesis(), nil, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseBase()
	replayed, release, err := backend.StateAtBlock(ctx, blocks[0], base.Copy(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := replayed.GetState(reader, common.Hash{}); got != (common.Hash{}) {
		t.Fatalf("unexpected pre-registration value %x", got)
	}
	release()
	if _, err := chain.InsertChain(blocks[1:]); err != nil {
		t.Fatal(err)
	}
	replayed, release, err = backend.StateAtBlock(ctx, blocks[0], base.Copy(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := replayed.GetState(reader, common.Hash{}); got != (common.Hash{}) {
		t.Fatalf("later registration changed replay: %x", got)
	}
	release()

	// The previous block's metadata is now recoverable. Supply a deliberately
	// inconsistent starting state to exercise the independent root check.
	wrong := base.Copy()
	wrong.SetState(reader, common.HexToHash("0x01"), common.HexToHash("0x02"))
	_, before, _ := base.Database().TrieDB().Size()
	replayed, release, err = backend.StateAtBlock(ctx, blocks[0], wrong, false, false)
	if err == nil || !strings.Contains(err.Error(), "replayed root") || replayed != nil || release != nil {
		t.Fatalf("replay with wrong base: state=%v release=%t err=%v", replayed, release != nil, err)
	}
	if _, after, _ := base.Database().TrieDB().Size(); after != before {
		t.Fatalf("failed replay retained trie nodes: size before %v, after %v", before, after)
	}
	t.Run("stored_side_branch", func(t *testing.T) {
		// Only the bodies are stored for this fork, so both blocks must be
		// replayed from genesis. Lookup by height would select the other fork.
		sideDB, side, _ := core.GenerateChainWithGenesis(genesis, engine, 2, func(_ int, b *core.BlockGen) {
			b.SetCoinbase(common.HexToAddress("0xabcd"))
		})
		defer sideDB.Close()
		for _, b := range side {
			rawdb.WriteBlock(db, b)
		}
		replayed, release, err := backend.StateAtBlock(ctx, side[1], nil, false, false)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		if got := replayed.IntermediateRoot(genesis.Config.Rules(side[1].Number(), false, side[1].Time())); got != side[1].Root() {
			t.Fatalf("replayed side branch root %v, want %v", got, side[1].Root())
		}
	})
}

func TestTraceTransactionRegistryCancellation(t *testing.T) {
	for _, scheme := range []string{rawdb.HashScheme, rawdb.PathScheme} {
		t.Run(scheme, func(t *testing.T) {
			f := newSyscoinRPCFixture(t, scheme, "disconnect")
			block := f.block.WithBody(types.Body{Transactions: types.Transactions{types.NewTx(&types.LegacyTx{})}})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			_, view, _, release, err := f.backend.StateAtTransaction(ctx, block, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			cancel()
			view.GetNEVMAddress(f.address)
			if err := view.MetadataReadError(); !errors.Is(err, context.Canceled) {
				t.Fatalf("registry lookup after cancellation: %v", err)
			}
		})
	}
}

func TestTraceTransactionIndexBeforeStateLookup(t *testing.T) {
	f := newSyscoinRPCFixture(t, rawdb.HashScheme, "disconnect")
	ctx := context.Background()
	_, _, s, release, err := f.backend.StateAtTransaction(ctx, f.block, 0)
	if err != nil || s == nil {
		t.Fatalf("empty block index zero: state=%v err=%v", s, err)
	}
	release()
	header := f.block.Header()
	header.ParentHash = common.HexToHash("0xdead") // Any attempted parent lookup would fail differently.
	empty := types.NewBlockWithHeader(header)
	oneTx := empty.WithBody(types.Body{Transactions: types.Transactions{types.NewTx(&types.LegacyTx{})}})
	for _, block := range []*types.Block{empty, oneTx} {
		for _, index := range []int{-1, 1} {
			_, _, s, release, err := f.backend.StateAtTransaction(ctx, block, index)
			if err == nil || !strings.Contains(err.Error(), "out of range") || s != nil || release != nil {
				t.Fatalf("block with %d transactions, index %d: state=%v release=%t err=%v", len(block.Transactions()), index, s, release != nil, err)
			}
		}
	}
}

func TestStorageRangeAtRejectsConcurrentPublication(t *testing.T) {
	f := newSyscoinRPCFixture(t, rawdb.HashScheme, "connect")
	f.eth.APIBackend = f.backend
	api := NewDebugAPI(f.eth)
	var capture disconnectReceiptKeyCapture
	rawdb.WriteHeaderNumber(&capture, f.block.Hash(), f.block.NumberU64())
	f.db.readMu.Lock()
	f.db.readKey, f.db.beforeRead = capture.key, func() {
		if err := f.mutate("connect"); err != nil {
			t.Fatal(err)
		}
	}
	f.db.readMu.Unlock()
	block := rpc.BlockNumberOrHashWithHash(f.block.Hash(), false)
	result, err := api.StorageRangeAt(context.Background(), block, 0, f.address, nil, 1)
	if !errors.Is(err, core.ErrSyscoinMetadataChanged) || result.Storage != nil || result.NextKey != nil {
		t.Fatalf("storage query overlapping publication: result=%v err=%v", result, err)
	}
	if _, err := api.StorageRangeAt(context.Background(), block, 0, f.address, nil, 1); err != nil {
		t.Fatalf("retry after publication: %v", err)
	}
}

func TestModifiedAccountsReturnsTrieReadError(t *testing.T) {
	alloc := make(types.GenesisAlloc)
	for i := 1; i <= 8; i++ {
		alloc[common.BytesToAddress([]byte{byte(i)})] = types.Account{Balance: big.NewInt(1)}
	}
	genesis := &core.Genesis{Config: params.AllEthashProtocolChanges, Alloc: alloc}
	db := &disconnectTestDB{Database: newNEVMTestMemoryDatabase()}
	defer db.Close()
	cache := core.DefaultConfig().WithStateScheme(rawdb.HashScheme)
	cache.TrieCleanLimit, cache.Preimages = 0, true
	chain, err := core.NewBlockChain(db, genesis, ethash.NewFaker(), cache)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	api := NewDebugAPI(&Ethereum{blockchain: chain})
	start := types.NewBlockWithHeader(&types.Header{Root: types.EmptyRootHash, Number: big.NewInt(0)})
	end := types.NewBlockWithHeader(&types.Header{Root: chain.Genesis().Root(), Number: big.NewInt(1)})
	changed, err := api.getModifiedAccounts(start.Header(), end.Header())
	if err != nil || len(changed) != len(alloc) {
		t.Fatalf("healthy enumeration returned %d accounts: %v", len(changed), err)
	}
	// Fail a late leaf read after earlier accounts have already been collected.
	st, err := trie.NewStateTrie(trie.StateTrieID(end.Root()), chain.TrieDB())
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := st.NodeIterator(nil)
	if err != nil {
		t.Fatal(err)
	}
	last := crypto.Keccak256Hash(changed[len(changed)-1].Bytes())
	var child common.Hash
	for nodes.Next(true) {
		if nodes.Leaf() && bytes.Equal(nodes.LeafKey(), last.Bytes()) {
			child = nodes.Parent()
			break
		}
	}
	if child == (common.Hash{}) || child == end.Root() {
		t.Fatalf("expected a stored child for the last account, got %v", child)
	}
	db.readMu.Lock()
	db.readKey, db.readErr = child.Bytes(), errors.New("trie read unavailable")
	db.readMu.Unlock()
	changed, err = api.getModifiedAccounts(start.Header(), end.Header())
	var missing *trie.MissingNodeError
	if changed != nil || !errors.As(err, &missing) || missing.NodeHash != child {
		t.Fatalf("unavailable child returned accounts=%v error=%v", changed, err)
	}
	// The same unreadable leaf must also fail a query covering only removals.
	old := types.NewBlockWithHeader(&types.Header{Root: end.Root(), Number: big.NewInt(0)})
	empty := types.NewBlockWithHeader(&types.Header{Root: types.EmptyRootHash, Number: big.NewInt(1)})
	changed, err = api.getModifiedAccounts(old.Header(), empty.Header())
	if changed != nil || !errors.As(err, &missing) || missing.NodeHash != child {
		t.Fatalf("unavailable removed account returned accounts=%v error=%v", changed, err)
	}
}

func TestSyscoinRPCHistoricalSYSHash(t *testing.T) {
	config := *params.AllEthashProtocolChanges
	config.SyscoinBlock, config.NexusBlock = big.NewInt(2), big.NewInt(2)
	sender := common.HexToAddress("0x7654")
	reader := common.HexToAddress("0x7777")
	genesis := &core.Genesis{Config: &config, BaseFee: big.NewInt(params.InitialBaseFee), GasLimit: 5_000_000,
		Alloc: types.GenesisAlloc{
			sender: {Balance: big.NewInt(params.Ether)},
			reader: {Code: program.New().Push(2).Op(vm.SYSBLOCKHASH).Push(0).Op(vm.MSTORE).Return(0, 32).Bytes()},
		},
	}
	db := newNEVMTestMemoryDatabase()
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(db, genesis, engine, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { chain.Stop(); db.Close() })
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 3, nil)
	t.Cleanup(func() { genDB.Close() })
	for _, block := range blocks[1:] {
		block.NevmBlockConnect = makeNEVMConnect(block, block.Hash().Bytes())
	}
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatal(err)
	}
	backend := &EthAPIBackend{eth: &Ethereum{blockchain: chain, chainDb: db, engine: engine, config: &ethconfig.Defaults}}
	server := rpc.NewServer()
	defer server.Stop()
	if err := server.RegisterName("eth", ethapi.NewBlockChainAPI(backend)); err != nil {
		t.Fatal(err)
	}
	if err := server.RegisterName("debug", tracers.NewAPI(backend)); err != nil {
		t.Fatal(err)
	}
	client := rpc.DialInProc(server)
	defer client.Close()
	ctx := context.Background()
	precompile := common.HexToAddress("0x61")
	gas := hexutil.Uint64(100_000)
	argsFor := func(height uint64) ethapi.TransactionArgs {
		data := hexutil.Bytes(binary.BigEndian.AppendUint64(nil, height))
		return ethapi.TransactionArgs{From: &sender, To: &precompile, Input: &data, Gas: &gas}
	}
	for _, tc := range []struct {
		name   string
		height uint64
		want   []byte
	}{
		{"genesis", 0, nil},
		{"preactivation", 1, nil},
		{"paired", 2, blocks[1].Hash().Bytes()},
		{"current", 3, nil},
		{"future", 4, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got hexutil.Bytes
			if err := client.CallContext(ctx, &got, "eth_call", argsFor(tc.height), "latest"); err != nil || !bytes.Equal(got, tc.want) {
				t.Fatalf("historical SYS hash at %d returned %x, err %v, want %x", tc.height, got, err, tc.want)
			}
		})
	}
	rawdb.DeleteSYSHash(db, 2)
	args := argsFor(2)
	opcodeArgs := ethapi.TransactionArgs{From: &sender, To: &reader, Gas: &gas}
	accessListArgs := args
	accessListArgs.GasPrice = (*hexutil.Big)(big.NewInt(params.GWei))
	simulation := map[string]any{"blockStateCalls": []any{map[string]any{"calls": []any{args}}}}
	for _, tc := range []struct {
		method string
		params []any
	}{
		{"eth_call", []any{args, "latest"}},
		{"eth_estimateGas", []any{opcodeArgs, "latest"}},
		{"eth_createAccessList", []any{accessListArgs, "latest"}},
		{"eth_simulateV1", []any{simulation, "latest"}},
		{"debug_traceCall", []any{opcodeArgs, "latest"}},
	} {
		t.Run(tc.method, func(t *testing.T) {
			var result json.RawMessage
			err := client.CallContext(ctx, &result, tc.method, tc.params...)
			if err == nil || !strings.Contains(err.Error(), "missing Syscoin pair at height 2") || result != nil {
				t.Fatalf("missing required SYS hash returned %s, err %v", result, err)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		height uint64
		block  uint64
	}{
		{"expired", 2, 50_003},
		{"above_canonical_head", 4, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got hexutil.Bytes
			blockOverride := map[string]any{"number": hexutil.Uint64(tc.block)}
			if err := client.CallContext(ctx, &got, "eth_call", argsFor(tc.height), "latest", nil, blockOverride); err != nil || len(got) != 0 {
				t.Fatalf("SYS hash at %d in overridden block %d returned %x, err %v", tc.height, tc.block, got, err)
			}
		})
	}
	// A simulation based at block 1 never receives a real Syscoin pair for
	// its synthetic block 2, even when the local chain has reached block 3.
	var simulated []struct {
		Calls []struct {
			ReturnData hexutil.Bytes
			Status     hexutil.Uint64
		}
	}
	simulation["blockStateCalls"] = []any{map[string]any{}, map[string]any{"calls": []any{args}}}
	if err := client.CallContext(ctx, &simulated, "eth_simulateV1", simulation, "0x1"); err != nil {
		t.Fatal(err)
	}
	if len(simulated) != 2 || len(simulated[1].Calls) != 1 || simulated[1].Calls[0].Status != 1 || len(simulated[1].Calls[0].ReturnData) != 0 {
		t.Fatalf("unexpected simulated SYS hash: %+v", simulated)
	}
}

func TestSyscoinRPCBackendReturnsLocalMetadataReadError(t *testing.T) {
	f := newSyscoinRPCFixture(t, rawdb.HashScheme, "disconnect")
	wantErr := errors.New("local metadata storage unavailable")
	for _, test := range []struct {
		name string
		key  []byte
		read func() error
	}{
		{"data hash", append([]byte{'w'}, f.da.Bytes()...), func() error {
			_, err := f.backend.ReadDataHash(context.Background(), f.da)
			return err
		}},
		{"address", append([]byte("nevm-address-"), f.address.Bytes()...), func() error {
			_, err := f.backend.GetNEVMAddress(context.Background(), f.address)
			return err
		}},
		{"historical BTC index", []byte("btcchk-last"), func() error {
			_, err := f.backend.ReadBTCCheckpointLastIndexAt(context.Background(), 1, f.block.Hash())
			return err
		}},
		{"BTC last index", []byte("btcchk-last"), func() error {
			_, err := f.backend.ReadBTCCheckpointLastIndex(context.Background())
			return err
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.db.readMu.Lock()
			f.db.readKey, f.db.readErr = test.key, wantErr
			f.db.readMu.Unlock()
			if err := test.read(); !errors.Is(err, wantErr) {
				t.Fatalf("metadata read returned %v, want storage error", err)
			}
			f.db.readMu.Lock()
			f.db.readKey, f.db.readErr = nil, nil
			f.db.readMu.Unlock()
		})
	}
}

// Begin must not capture an apparently stable generation between durable commit
// and publication of the matching cache/head. Existing atomic-write tests inspect
// this exact boundary; the callback cannot call a read scope synchronously because
// it runs inside the writer's publication lock.
func TestSyscoinRPCReadWaitsForCanonicalPublication(t *testing.T) {
	for _, scheme := range []string{rawdb.HashScheme, rawdb.PathScheme} {
		for _, operation := range []string{"connect", "disconnect", "sethead"} {
			t.Run(scheme+"/"+operation, func(t *testing.T) {
				f := newSyscoinRPCFixture(t, scheme, operation)
				validateOld := f.backend.BeginSyscoinMetadataRead()
				oldHead := f.eth.blockchain.CurrentBlock().Hash()
				committed, resume := make(chan struct{}), make(chan struct{})
				var release, committedOnce sync.Once
				defer release.Do(func() { close(resume) })
				f.db.mu.Lock()
				f.db.afterWrite = func() {
					if rawdb.ReadHeadBlockHash(f.db) == oldHead {
						return // Body/state persistence is not canonical publication.
					}
					committedOnce.Do(func() { close(committed); <-resume })
				}
				f.db.mu.Unlock()
				updated := make(chan error, 1)
				go func() { updated <- f.mutate(operation) }()
				syscoinRPCWait(t, committed, "durable canonical commit")
				if f.eth.blockchain.CurrentBlock().Hash() != oldHead {
					t.Fatal("test did not stop before cached head publication")
				}
				started := make(chan struct{})
				opened := make(chan func() error, 1)
				go func() { close(started); opened <- f.backend.BeginSyscoinMetadataRead() }()
				syscoinRPCWait(t, started, "read scope start")
				readStarted := make(chan struct{}, 4)
				checked := make(chan error, 1)
				read := make(chan string, 3)
				go func() { readStarted <- struct{}{}; checked <- validateOld() }()
				go func() {
					readStarted <- struct{}{}
					f.backend.ReadDataHash(context.Background(), f.da)
					read <- "DA"
				}()
				go func() {
					readStarted <- struct{}{}
					f.backend.GetNEVMAddress(context.Background(), f.address)
					read <- "address"
				}()
				go func() {
					readStarted <- struct{}{}
					f.backend.ReadBTCCheckpointLastIndex(context.Background())
					read <- "BTC"
				}()
				for i := 0; i < 4; i++ {
					syscoinRPCWait(t, readStarted, "metadata lookup or scope validation")
				}
				select {
				case <-opened:
					t.Fatal("read scope opened between durable commit and head publication")
				case <-checked:
					t.Fatal("read scope validated between durable commit and head publication")
				case metadata := <-read:
					t.Fatalf("%s lookup completed between durable commit and head publication", metadata)
				case <-time.After(25 * time.Millisecond):
				}
				release.Do(func() { close(resume) })
				select {
				case err := <-updated:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("canonical update did not finish")
				}
				select {
				case validate := <-opened:
					if err := validate(); err != nil {
						t.Fatalf("post-publication scope: %v", err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("read scope did not open after canonical publication")
				}
				select {
				case err := <-checked:
					if !errors.Is(err, core.ErrSyscoinMetadataChanged) {
						t.Fatalf("old scope after canonical publication: %v", err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("old scope did not validate after canonical publication")
				}
				for i := 0; i < 3; i++ {
					select {
					case <-read:
					case <-time.After(5 * time.Second):
						t.Fatal("metadata lookup did not finish after canonical publication")
					}
				}
				for _, metadata := range []string{"da", "address", "btc"} {
					f.checkCall(t, metadata)
				}
			})
		}
	}
}

func TestSyscoinRPCFailedPublicationAndRetry(t *testing.T) {
	for _, operation := range []string{"connect", "disconnect", "sethead"} {
		t.Run(operation, func(t *testing.T) {
			f := newSyscoinRPCFixture(t, rawdb.HashScheme, operation)
			validate := f.backend.BeginSyscoinMetadataRead()
			oldHead := f.eth.blockchain.CurrentBlock().Hash()
			writeErr := errors.New("injected canonical write failure")
			f.db.mu.Lock()
			if operation == "connect" {
				// Preserve the initial body write, then fail canonical publication.
				f.db.afterWrite = func() { f.db.fail = writeErr }
			} else {
				f.db.fail = writeErr
			}
			f.db.mu.Unlock()
			if err := f.mutate(operation); !errors.Is(err, writeErr) {
				t.Fatalf("failed update: %v", err)
			}
			f.db.mu.Lock()
			f.db.afterWrite, f.db.fail = nil, nil
			f.db.mu.Unlock()
			if f.eth.blockchain.CurrentBlock().Hash() != oldHead {
				t.Fatal("failed publication changed cached head")
			}
			if err := validate(); !errors.Is(err, core.ErrSyscoinMetadataChanged) {
				t.Fatalf("failed publication did not conservatively invalidate reader: %v", err)
			}
			for _, metadata := range []string{"da", "address", "btc"} {
				f.checkCall(t, metadata)
			}
			validate = f.backend.BeginSyscoinMetadataRead()
			if err := f.mutate(operation); err != nil {
				t.Fatalf("retry: %v", err)
			}
			if err := validate(); !errors.Is(err, core.ErrSyscoinMetadataChanged) {
				t.Fatalf("retry did not invalidate reader: %v", err)
			}
			for _, metadata := range []string{"da", "address", "btc"} {
				f.checkCall(t, metadata)
			}
		})
	}
}
