// Copyright 2026 The go-ethereum Authors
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

package tracers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/core/vm/program"
	"github.com/ethereum/go-ethereum/internal/ethapi"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/rpc"
)

type syscoinReadBackend struct {
	*testBackend
	generation        atomic.Uint64
	changeOnSelection bool
	beforeCheck       func()
}

func (b *syscoinReadBackend) BeginSyscoinMetadataRead() func() error {
	generation := b.generation.Load()
	return func() error {
		if b.beforeCheck != nil {
			b.beforeCheck()
		}
		if b.generation.Load() != generation {
			return core.ErrSyscoinMetadataChanged
		}
		return nil
	}
}

func (b *syscoinReadBackend) BlockByNumber(ctx context.Context, number rpc.BlockNumber) (*types.Block, error) {
	block, err := b.testBackend.BlockByNumber(ctx, number)
	if b.changeOnSelection {
		b.generation.Add(1)
	}
	return block, err
}

func (b *syscoinReadBackend) BlockByHash(ctx context.Context, hash common.Hash) (*types.Block, error) {
	block, err := b.testBackend.BlockByHash(ctx, hash)
	if b.changeOnSelection {
		b.generation.Add(1)
	}
	return block, err
}

func newSyscoinReadBackend(t *testing.T, blocks int) *syscoinReadBackend {
	t.Helper()
	backend := makeSyscoinReadBackend(t, blocks)
	t.Cleanup(backend.teardown)
	return backend
}

// makeSyscoinReadBackend leaves cleanup to tests that must first join workers.
func makeSyscoinReadBackend(t *testing.T, blocks int) *syscoinReadBackend {
	t.Helper()
	accounts := newAccounts(2)
	genesis := &core.Genesis{
		Config: params.TestChainConfig,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(params.Ether)},
		},
	}
	b := newTestBackend(t, blocks, genesis, func(i int, block *core.BlockGen) {
		tx, err := types.SignTx(types.NewTransaction(uint64(i), accounts[1].addr, big.NewInt(1), params.TxGas, block.BaseFee(), nil), types.HomesteadSigner{}, accounts[0].key)
		if err != nil {
			t.Fatal(err)
		}
		block.AddTx(tx)
	})
	return &syscoinReadBackend{testBackend: b}
}

func TestSyscoinTraceMetadataRead(t *testing.T) {
	backend := newSyscoinReadBackend(t, 2)
	api := NewAPI(backend)
	block := backend.chain.GetBlockByNumber(1)
	rawdb.WriteBadBlock(backend.chaindb, block)
	blob, err := rlp.EncodeToBytes(block)
	if err != nil {
		t.Fatal(err)
	}
	file := t.TempDir() + "/block.rlp"
	if err := os.WriteFile(file, blob, 0600); err != nil {
		t.Fatal(err)
	}
	to := common.Address{1}
	cases := []struct {
		name string
		call func() (interface{}, error)
	}{
		{"block_number", func() (interface{}, error) { return api.TraceBlockByNumber(context.Background(), 1, nil) }},
		{"block_hash", func() (interface{}, error) { return api.TraceBlockByHash(context.Background(), block.Hash(), nil) }},
		{"raw_block", func() (interface{}, error) { return api.TraceBlock(context.Background(), blob, nil) }},
		{"block_file", func() (interface{}, error) { return api.TraceBlockFromFile(context.Background(), file, nil) }},
		{"bad_block", func() (interface{}, error) { return api.TraceBadBlock(context.Background(), block.Hash(), nil) }},
		{"intermediate_roots", func() (interface{}, error) { return api.IntermediateRoots(context.Background(), block.Hash(), nil) }},
		{"transaction", func() (interface{}, error) {
			return api.TraceTransaction(context.Background(), block.Transactions()[0].Hash(), nil)
		}},
		{"call", func() (interface{}, error) {
			return api.TraceCall(context.Background(), ethapi.TransactionArgs{To: &to}, new(rpc.BlockNumberOrHashWithNumber(1)), nil)
		}},
		{"call_tx_index", func() (interface{}, error) {
			return api.TraceCall(context.Background(), ethapi.TransactionArgs{To: &to}, new(rpc.BlockNumberOrHashWithNumber(1)), &TraceCallConfig{TxIndex: new(hexutil.Uint)})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backend.changeOnSelection = false
			if _, err := tc.call(); err != nil {
				t.Fatalf("stable generation failed: %v", err)
			}
			backend.changeOnSelection = true
			result, err := tc.call()
			if !errors.Is(err, core.ErrSyscoinMetadataChanged) {
				t.Fatalf("got %v, want metadata invalidation", err)
			}
			if result != nil && !reflect.ValueOf(result).IsNil() {
				t.Fatalf("invalidated result was not discarded: %#v", result)
			}
		})
	}
	// Even failed block selection must not conceal an intervening publication.
	if result, err := api.TraceBlockByNumber(context.Background(), 100, nil); result != nil || !errors.Is(err, core.ErrSyscoinMetadataChanged) {
		t.Fatalf("selection error was not replaced: result %v, err %v", result, err)
	}
}

func TestSyscoinTraceFileMetadataCleanup(t *testing.T) {
	backend := newSyscoinReadBackend(t, 1)
	api := NewAPI(backend)
	block := backend.chain.GetBlockByNumber(1)
	rawdb.WriteBadBlock(backend.chaindb, block)
	directory := t.TempDir()
	t.Setenv("TMPDIR", directory)
	for _, bad := range []bool{false, true} {
		// State release runs after the files were written but before validation.
		backend.relHook = func() { backend.generation.Add(1) }
		var files []string
		var err error
		if bad {
			files, err = api.StandardTraceBadBlockToFile(context.Background(), block.Hash(), nil)
		} else {
			files, err = api.StandardTraceBlockToFile(context.Background(), block.Hash(), nil)
		}
		if files != nil || !errors.Is(err, core.ErrSyscoinMetadataChanged) {
			t.Fatalf("invalidated file trace returned files %v, err %v", files, err)
		}
		entries, err := os.ReadDir(directory)
		if err != nil || len(entries) != 0 {
			t.Fatalf("invalidated trace files remain: %v, err %v", entries, err)
		}
	}
}

// SYSCOIN: exercise the file logger on the EVM used for block replay.
func TestSyscoinTraceFileOpcodes(t *testing.T) {
	accounts := newAccounts(3)
	genesis := &core.Genesis{
		Config: params.TestChainConfig,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(params.Ether)},
			accounts[1].addr: {Code: common.FromHex("0x600060000100")}, // PUSH1 PUSH1 ADD STOP
			accounts[2].addr: {Code: common.FromHex("0x600060000200")}, // PUSH1 PUSH1 MUL STOP
		},
	}
	backend := newTestBackend(t, 1, genesis, func(_ int, block *core.BlockGen) {
		for i, account := range accounts[1:] {
			tx, err := types.SignTx(types.NewTransaction(uint64(i), account.addr, new(big.Int), 50000, block.BaseFee(), nil), types.HomesteadSigner{}, accounts[0].key)
			if err != nil {
				t.Fatal(err)
			}
			block.AddTx(tx)
		}
	})
	t.Cleanup(backend.teardown)
	api := NewAPI(backend)
	block := backend.chain.GetBlockByNumber(1)
	wantOps := [][]string{{"PUSH1", "PUSH1", "ADD", "STOP"}, {"PUSH1", "PUSH1", "MUL", "STOP"}}
	for _, tc := range []struct {
		name   string
		config *StdTraceConfig
		want   [][]string
	}{
		{"whole_block", nil, wantOps},
		{"second_transaction", &StdTraceConfig{TxHash: block.Transactions()[1].Hash()}, wantOps[1:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files, err := api.StandardTraceBlockToFile(context.Background(), block.Hash(), tc.config)
			t.Cleanup(func() { removeSyscoinTraceFiles(files) })
			if err != nil || len(files) != len(tc.want) {
				t.Fatalf("want %d trace files, got %v, error %v", len(tc.want), files, err)
			}
			for i, file := range files {
				data, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				decoder := json.NewDecoder(bytes.NewReader(data))
				var ops []string
				for {
					var record struct{ OpName string }
					if err := decoder.Decode(&record); err == io.EOF {
						break
					} else if err != nil {
						t.Fatal(err)
					}
					if record.OpName != "" {
						ops = append(ops, record.OpName)
					}
				}
				if !reflect.DeepEqual(ops, tc.want[i]) {
					t.Fatalf("trace %d contains opcodes %v, want %v", i, ops, tc.want[i])
				}
			}
		})
	}
}

// SYSCOIN: inject a local trie failure while preserving the canonical test chain.
var errTraceTrie = errors.New("trace account trie unavailable")

type traceFaultTrie struct{ state.Trie }

func (traceFaultTrie) UpdateAccount(common.Address, *types.StateAccount, int) error {
	return errTraceTrie
}

type traceFaultDatabase struct {
	state.Database
	failUpdates bool
}

type traceVaultFaultReader struct{ state.Reader }

func (r traceVaultFaultReader) Account(addr common.Address) (*types.StateAccount, error) {
	if addr == params.VaultManager {
		return nil, errTraceTrie
	}
	return r.Reader.Account(addr)
}

func (db traceFaultDatabase) Reader(root common.Hash) (state.Reader, error) {
	r, err := db.Database.Reader(root)
	if err != nil {
		return nil, err
	}
	return traceVaultFaultReader{r}, nil
}

func (db traceFaultDatabase) OpenTrie(root common.Hash) (state.Trie, error) {
	tr, err := db.Database.OpenTrie(root)
	if err != nil || !db.failUpdates {
		return tr, err
	}
	return traceFaultTrie{tr}, nil
}

type traceFaultBackend struct {
	*syscoinReadBackend
	parentHeight uint64
	beforeReplay bool
}

func (b *traceFaultBackend) StateAtBlock(ctx context.Context, block *types.Block, base *state.StateDB, readOnly, preferDisk bool) (*state.StateDB, StateReleaseFunc, error) {
	s, release, err := b.syscoinReadBackend.StateAtBlock(ctx, block, base, readOnly, preferDisk)
	if err != nil || block.NumberU64() != b.parentHeight {
		return s, release, err
	}
	s, err = state.New(block.Root(), traceFaultDatabase{Database: s.Database(), failUpdates: !b.beforeReplay})
	if err != nil {
		release()
		return nil, nil, err
	}
	if b.beforeReplay {
		// Record an account read fault in a parent state with a copyable trie.
		s.GetBalance(params.VaultManager)
	}
	return s, release, nil
}

func TestSyscoinTraceChainProducerFault(t *testing.T) {
	backend := &traceFaultBackend{syscoinReadBackend: newSyscoinReadBackend(t, 3), parentHeight: 1, beforeReplay: true}
	var refs, releases atomic.Uint64
	backend.refHook = func() { refs.Add(1) }
	backend.relHook = func() { releases.Add(1) }
	results := NewAPI(backend).traceChain(backend.chain.GetBlockByNumber(0), backend.chain.GetBlockByNumber(3), nil, nil)
	var received []*blockTraceResult
	for result := range results {
		received = append(received, result)
	}
	if len(received) != 2 || received[0].Block != 1 || received[0].Error != "" || len(received[0].Traces) != 1 {
		t.Fatalf("missing successful prefix and terminal fault: %#v", received)
	}
	failed := received[1]
	if failed.Block != 2 || failed.Hash != backend.chain.GetBlockByNumber(2).Hash() ||
		!strings.Contains(failed.Error, errTraceTrie.Error()) || len(failed.Traces) != 0 {
		t.Fatalf("incorrect terminal failure: %#v", failed)
	}
	if refs.Load() != 2 || releases.Load() != refs.Load() {
		t.Fatalf("state ownership imbalance: acquired %d, released %d", refs.Load(), releases.Load())
	}
}

func TestSyscoinTraceFileReadFault(t *testing.T) {
	backend := &traceFaultBackend{syscoinReadBackend: newSyscoinReadBackend(t, 1), beforeReplay: true}
	directory := t.TempDir()
	t.Setenv("TMPDIR", directory)
	files, err := NewAPI(backend).StandardTraceBlockToFile(context.Background(), backend.chain.GetBlockByNumber(1).Hash(), nil)
	if files != nil || err == nil || !strings.Contains(err.Error(), errTraceTrie.Error()) {
		t.Fatalf("want trace read fault with no files, got %v, %v", files, err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("incomplete trace still on disk: %v, %v", entries, err)
	}
}

func TestSyscoinIntermediateRootsFinalTrieFault(t *testing.T) {
	// Transaction execution succeeds. Only writing its final account root fails.
	backend := &traceFaultBackend{syscoinReadBackend: newSyscoinReadBackend(t, 1)}
	roots, err := NewAPI(backend).IntermediateRoots(context.Background(), backend.chain.GetBlockByNumber(1).Hash(), nil)
	if roots != nil || err == nil || !strings.Contains(err.Error(), errTraceTrie.Error()) {
		t.Fatalf("want final trie fault with no roots, got %v, %v", roots, err)
	}
}

func TestSyscoinEmptyBlockTraceVaultReadFault(t *testing.T) {
	config := *params.TestChainConfig
	config.SyscoinBlock = big.NewInt(0)
	config.NexusBlock = big.NewInt(0)
	config.VaultMigrationBlock = big.NewInt(1)
	config.VaultManagerV2 = common.Address{2}
	chain := newTestBackend(t, 1, &core.Genesis{Config: &config}, nil)
	t.Cleanup(chain.teardown)
	block := chain.chain.GetBlockByNumber(1)
	healthy := NewAPI(chain)
	faulty := NewAPI(&traceFaultBackend{syscoinReadBackend: &syscoinReadBackend{testBackend: chain}})
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		call func(*API) (int, error)
	}{
		{"block", func(api *API) (int, error) {
			result, err := api.TraceBlockByHash(ctx, block.Hash(), nil)
			return len(result), err
		}},
		{"intermediate_roots", func(api *API) (int, error) {
			result, err := api.IntermediateRoots(ctx, block.Hash(), nil)
			return len(result), err
		}},
		{"files", func(api *API) (int, error) {
			result, err := api.StandardTraceBlockToFile(ctx, block.Hash(), nil)
			return len(result), err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if n, err := tc.call(healthy); n != 0 || err != nil {
				t.Fatalf("healthy empty trace returned %d items, error %v", n, err)
			}
			if n, err := tc.call(faulty); n != 0 || err == nil || !strings.Contains(err.Error(), errTraceTrie.Error()) {
				t.Fatalf("expected vault read error, got %d items, error %v", n, err)
			}
		})
	}
}

func TestSyscoinTraceFileOutputFault(t *testing.T) {
	for _, stage := range []string{"write", "close"} {
		t.Run(stage, func(t *testing.T) {
			dir := t.TempDir()
			previous := dir + "/previous.json"
			if err := os.WriteFile(previous, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			name := dir + "/trace.json"
			if err := os.WriteFile(name, nil, 0600); err != nil {
				t.Fatal(err)
			}
			dump, err := os.Open(name) // The read-only file will reject a buffered write.
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { dump.Close() })
			writer := bufio.NewWriter(dump)
			if stage == "write" {
				if _, err := writer.WriteString("{}"); err != nil {
					t.Fatal(err)
				}
			} else if err := dump.Close(); err != nil {
				t.Fatal(err)
			}
			err = finishStandardTraceFile(writer, dump, []string{previous, name})
			var pathErr *os.PathError
			if !errors.As(err, &pathErr) || pathErr.Op != stage {
				t.Fatalf("missing %s error: %v", stage, err)
			}
			if entries, err := os.ReadDir(dir); len(entries) != 0 || err != nil {
				t.Fatalf("incomplete trace files remain: %v, error %v", entries, err)
			}
		})
	}
}

type traceBaseBackend struct {
	*testBackend
	sourceBalance, destinationBalance *big.Int
}

func (b *traceBaseBackend) StateAtBlock(ctx context.Context, block *types.Block, base *state.StateDB, readOnly, preferDisk bool) (*state.StateDB, StateReleaseFunc, error) {
	if base != nil {
		b.sourceBalance = base.GetBalance(params.VaultManager).ToBig()
		b.destinationBalance = base.GetBalance(b.ChainConfig().VaultManagerV2).ToBig()
	}
	return b.testBackend.StateAtBlock(ctx, block, base, readOnly, preferDisk)
}

func TestSyscoinTraceChainPreservesParentState(t *testing.T) {
	config := *params.TestChainConfig
	config.SyscoinBlock = big.NewInt(0)
	config.NexusBlock, config.VaultMigrationBlock = big.NewInt(0), big.NewInt(1)
	config.VaultManagerV2 = common.Address{2}
	funds := big.NewInt(100)
	sender := newAccounts(1)[0]
	contract := common.Address{3}
	code := program.New().Push(config.VaultManagerV2).Op(vm.BALANCE).Push(0).Op(vm.MSTORE).Return(0, 32).Bytes()
	genesis := &core.Genesis{
		Config: &config,
		Alloc: types.GenesisAlloc{
			params.VaultManager: {Balance: funds},
			sender.addr:         {Balance: big.NewInt(params.Ether)},
			contract:            {Code: code},
		},
	}
	b := &traceBaseBackend{testBackend: newTestBackend(t, 2, genesis, func(i int, block *core.BlockGen) {
		if i == 0 {
			block.AddTx(types.MustSignNewTx(sender.key, block.Signer(), &types.LegacyTx{To: &contract, Gas: 50000, GasPrice: block.BaseFee()}))
		}
	})}
	t.Cleanup(b.teardown)
	var results []*blockTraceResult
	for result := range NewAPI(b).traceChain(b.chain.Genesis(), b.chain.GetBlockByNumber(2), nil, nil) {
		results = append(results, result)
	}
	if len(results) != 2 || results[0].Block != 1 || results[1].Block != 2 || results[1].Error != "" || len(results[0].Traces) != 1 {
		t.Fatalf("incomplete range trace: %#v", results)
	}
	var worker struct{ ReturnValue common.Hash }
	trace := results[0].Traces[0]
	raw, ok := trace.Result.(json.RawMessage)
	if !ok || json.Unmarshal(raw, &worker) != nil || worker.ReturnValue != common.BigToHash(funds) {
		t.Fatalf("worker did not see migrated funds: result %s, error %s", raw, trace.Error)
	}
	if b.sourceBalance == nil || b.sourceBalance.Cmp(funds) != 0 || b.destinationBalance.Sign() != 0 {
		t.Fatalf("reused parent already applied migration: source %v, destination %v", b.sourceBalance, b.destinationBalance)
	}
}

func TestSyscoinTraceChainMetadataRead(t *testing.T) {
	for _, invalidate := range []bool{false, true} {
		t.Run(map[bool]string{false: "stable", true: "changed_after_first_notification"}[invalidate], func(t *testing.T) {
			backend := newSyscoinReadBackend(t, 3)
			var checks, refs, releases atomic.Uint64
			backend.refHook = func() { refs.Add(1) }
			backend.relHook = func() { releases.Add(1) }
			backend.beforeCheck = func() {
				// The first check covers selection; the next accepts block 1.
				if checks.Add(1) == 3 && invalidate {
					backend.generation.Add(1)
				}
			}
			server := rpc.NewServer()
			if err := server.RegisterName("debug", NewAPI(backend)); err != nil {
				t.Fatal(err)
			}
			defer server.Stop()
			client := rpc.DialInProc(server)
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			results := make(chan *blockTraceResult, 4)
			sub, err := client.Subscribe(ctx, "debug", results, "traceChain", "0x0", "0x3")
			if err != nil {
				t.Fatal(err)
			}
			defer sub.Unsubscribe()
			want := 3
			if invalidate {
				want = 2
			}
			for i := 0; i < want; i++ {
				select {
				case result := <-results:
					if invalidate && i == 1 {
						if result.Error != core.ErrSyscoinMetadataChanged.Error() || len(result.Traces) != 0 {
							t.Fatalf("want terminal invalidation without traces, got %#v", result)
						}
					} else if result.Error != "" || len(result.Traces) != 1 || uint64(result.Block) != uint64(i+1) {
						t.Fatalf("unexpected valid notification: %#v", result)
					}
				case <-ctx.Done():
					t.Fatal("trace chain did not publish expected results")
				}
			}
			for refs.Load() != releases.Load() {
				select {
				case <-ctx.Done():
					t.Fatalf("state references leaked: refs %d, releases %d", refs.Load(), releases.Load())
				case <-time.After(time.Millisecond):
				}
			}
			select {
			case result := <-results:
				t.Fatalf("unexpected notification after completion: %#v", result)
			default:
			}
		})
	}
}

func TestSyscoinTraceChainAbortReleasesQueuedStates(t *testing.T) {
	// Block every worker and queue at least one further task before aborting.
	// The extra second task makes the first queued send happen before the
	// producer signals that the final state has been prepared.
	blocks := runtime.NumCPU() + 2
	if blocks >= maximumPendingTraceStates {
		t.Skip("worker count exceeds the state tracker test bound")
	}
	backend := makeSyscoinReadBackend(t, blocks)
	var refs, releases atomic.Uint64
	prepared := make(chan struct{})
	backend.refHook = func() {
		if refs.Add(1) == uint64(blocks) {
			close(prepared)
		}
	}
	backend.relHook = func() { releases.Add(1) }
	resume := make(chan struct{})
	var resumeOnce sync.Once
	tracerName := "syscoinQueuedStateAbortTracer"
	DefaultDirectory.Register(tracerName, func(*Context, json.RawMessage, *params.ChainConfig) (*Tracer, error) {
		<-resume
		return &Tracer{
			Hooks:     &tracing.Hooks{},
			GetResult: func() (json.RawMessage, error) { return json.RawMessage("{}"), nil },
			Stop:      func(error) {},
		}, nil
	}, false)
	closed := make(chan error)
	var closeOnce sync.Once
	api := NewAPI(backend)
	results := api.traceChain(backend.chain.GetBlockByNumber(0), backend.chain.GetBlockByNumber(uint64(blocks)), &TraceConfig{Tracer: &tracerName}, closed)
	defer func() {
		// A setup/assertion timeout must also join workers before mutating
		// their tracer registry or shutting down the state backend.
		closeOnce.Do(func() { close(closed) })
		resumeOnce.Do(func() { close(resume) })
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		for {
			select {
			case _, ok := <-results:
				if !ok {
					delete(DefaultDirectory.elems, tracerName)
					backend.teardown()
					return
				}
			case <-timer.C:
				// Leave resources intact if workers cannot be joined safely.
				t.Error("trace workers did not stop during cleanup")
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	select {
	case <-prepared:
	case <-ctx.Done():
		t.Fatal("workers did not accumulate queued state")
	}
	closeOnce.Do(func() { close(closed) })
	resumeOnce.Do(func() { close(resume) })
	for {
		select {
		case _, ok := <-results:
			if !ok {
				if got := releases.Load(); got != uint64(blocks) {
					t.Fatalf("aborted trace leaked queued states: refs %d, releases %d", refs.Load(), got)
				}
				return
			}
		case <-ctx.Done():
			t.Fatal("aborted workers did not finish draining")
		}
	}
}

type registryTraceBackend struct {
	*testBackend
	reads   atomic.Int32
	failure error
	timed   atomic.Bool
}

func (b *registryTraceBackend) NEVMAddressChanges(ctx context.Context, number uint64, hash common.Hash) (map[common.Address][]byte, error) {
	b.reads.Add(1)
	_, timed := ctx.Deadline()
	b.timed.Store(timed)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if number != 0 || hash != b.chain.Genesis().Hash() {
		return nil, errors.New("expected parent selection")
	}
	return map[common.Address][]byte{{}: {0, 0, 0, 12}}, b.failure
}

// The ordinary tracer fixture returns a chain with no Core pairing. Return the
// request's populated registry view as StateAtTransaction does after a prefix.
func (b *registryTraceBackend) StateAtTransaction(ctx context.Context, block *types.Block, index int) (*types.Transaction, vm.BlockContext, *state.StateDB, StateReleaseFunc, error) {
	tx, _, db, release, err := b.testBackend.StateAtTransaction(ctx, block, index)
	if err != nil {
		return nil, vm.BlockContext{}, nil, nil, err
	}
	view := core.NewEVMBlockContext(block.Header(), ethapi.NewReplayChainContext(ctx, b), nil)
	if index > 0 {
		view.GetNEVMAddress(common.Address{})
		if err := view.MetadataReadError(); err != nil {
			release()
			return nil, vm.BlockContext{}, nil, nil, err
		}
	}
	return tx, view, db, release, nil
}

func TestSyscoinTraceParallelRegistry(t *testing.T) {
	// Route a deterministic tracer through the parallel dispatcher.
	name := "syscoinRegistryTrace"
	DefaultDirectory.Register(name, func(*Context, json.RawMessage, *params.ChainConfig) (*Tracer, error) {
		return &Tracer{Hooks: &tracing.Hooks{}, GetResult: func() (json.RawMessage, error) { return json.RawMessage("{}"), nil }, Stop: func(error) {}}, nil
	}, true)
	defer delete(DefaultDirectory.elems, name)
	accounts := newAccounts(1)
	genesis := &core.Genesis{Config: params.TestChainConfig, Alloc: types.GenesisAlloc{accounts[0].addr: {Balance: big.NewInt(params.Ether)}}}
	b := &registryTraceBackend{testBackend: newTestBackend(t, 2, genesis, func(i int, block *core.BlockGen) {
		to := common.HexToAddress("0x62")
		if i == 1 {
			to = common.Address{1}
		}
		for j := 0; j < 3; j++ {
			tx, err := types.SignTx(types.NewTransaction(uint64(i*3+j), to, new(big.Int), 50000, block.BaseFee(), make([]byte, 20)), types.HomesteadSigner{}, accounts[0].key)
			if err != nil {
				t.Fatal(err)
			}
			block.AddTx(tx)
		}
	})}
	defer b.teardown()
	// Only the replay uses the Syscoin precompiles. The fixture omits Core pairing data.
	cfg := *b.ChainConfig()
	cfg.SyscoinBlock, cfg.NexusBlock = big.NewInt(0), big.NewInt(0)
	b.chainConfig = &cfg
	api := NewAPI(b)
	t.Run("call", func(t *testing.T) {
		to, input, gas := common.HexToAddress("0x62"), hexutil.Bytes(make([]byte, 20)), hexutil.Uint64(100000)
		args := ethapi.TransactionArgs{From: &accounts[0].addr, To: &to, Input: &input, Gas: &gas}
		timeout := "1s"
		opts := &TraceCallConfig{TraceConfig: TraceConfig{Timeout: &timeout}}
		zero, one := hexutil.Uint(0), hexutil.Uint(1)
		for _, index := range []*hexutil.Uint{nil, &zero, &one} {
			opts.TxIndex = index
			b.reads.Store(0)
			b.timed.Store(false)
			at := rpc.BlockNumber(0)
			if index != nil {
				at = 1
			}
			_, err := api.TraceCall(context.Background(), args, new(rpc.BlockNumberOrHashWithNumber(at)), opts)
			if err != nil || b.reads.Load() != 1 || b.timed.Load() != (index != &one) {
				t.Errorf("call at %d: %d registry walks, timed=%v, err=%v", at, b.reads.Load(), b.timed.Load(), err)
			}
		}
		opts.TxIndex = nil
		timeout = "0s"
		if _, err := api.TraceCall(context.Background(), args, new(rpc.BlockNumberOrHashWithNumber(0)), opts); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expired trace: %v", err)
		}
	})
	for _, tc := range []struct {
		height  rpc.BlockNumber
		want    int32
		failure error
	}{
		{2, 0, nil}, {1, 1, nil}, {1, 1, errors.New("missing registry history")}, {1, 1, nil},
	} {
		b.failure = tc.failure
		b.reads.Store(0)
		results, err := api.TraceBlockByNumber(t.Context(), tc.height, &TraceConfig{Tracer: &name})
		if !errors.Is(err, tc.failure) || b.reads.Load() != tc.want {
			t.Fatalf("block %d: %d history reads, error %v; want %d, %v", tc.height, b.reads.Load(), err, tc.want, tc.failure)
		}
		if err != nil {
			continue
		}
		if len(results) != 3 {
			t.Fatalf("got %d traces", len(results))
		}
		for _, res := range results {
			if res.Error != "" {
				t.Fatal(res.Error)
			}
		}
	}
}
