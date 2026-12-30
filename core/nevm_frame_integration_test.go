// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package core_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/internal/ethapi"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/holiman/uint256"
)

// SYSCOIN: verify signed wallet envelopes against the paired vault rules.

type nevmSignedCall struct {
	Kind                                string
	Raw                                 hexutil.Bytes
	Sender, Target                      common.Address
	Nonce                               uint64
	NextCommitment, SignatureHash, TxID common.Hash
	Value, MaxGas                       string
	Data                                hexutil.Bytes
}

type nevmWalletFixture struct {
	ChainID                                           uint64
	GenesisHash, CreationCodeHash                     common.Hash
	InitialBalance                                    string
	Sender, Factory, Implementation, Recipient, Vault common.Address
	FactoryCode, ImplementationCode                   hexutil.Bytes
	InitialCommitment, Commitment                     common.Hash
	Transactions                                      []nevmSignedCall
}

type nevmProxyFixture struct {
	Implementation                common.Address
	ProxyCode, ImplementationCode hexutil.Bytes
	Storage                       map[common.Hash]common.Hash
	Log                           struct{ Topics []common.Hash }
}

func nevmCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Use externally signed calls and the initialized Solidity proxy snapshot.
// Only a private copy of the chain configuration has the activation set.
func TestNEVMFrameIntegration(t *testing.T) {
	dir := os.Getenv("NEVM_FRAME_INTEGRATION_DIR")
	exports := dir
	if dir == "" {
		dir = filepath.Join("testdata", "nevm-frames")
		exports = t.TempDir()
	}
	load := func(t *testing.T, name string, dest any) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name+".json"))
		nevmCheck(t, err)
		nevmCheck(t, json.Unmarshal(b, dest))
	}
	var proxy nevmProxyFixture
	load(t, "proxy-fixture", &proxy)
	for _, network := range []struct {
		cfg     *params.ChainConfig
		genesis common.Hash
	}{
		{params.SyscoinChainConfig, params.SyscoinGenesisHash},
		{params.TanenbaumChainConfig, params.TanenbaumGenesisHash},
	} {
		label := network.cfg.ChainID.String()
		t.Run(label, func(t *testing.T) {
			var wallet nevmWalletFixture
			load(t, "nevm-"+label, &wallet)
			cfg := *network.cfg
			cfg.NEVMFramesBlock = new(big.Int).Add(cfg.VaultMigrationBlock, big.NewInt(10))
			if wallet.GenesisHash != network.genesis || wallet.ChainID != cfg.ChainID.Uint64() || wallet.Vault != cfg.VaultManagerV2 ||
				len(wallet.Transactions) != 3 || wallet.Commitment == (common.Hash{}) || len(proxy.Log.Topics) != 3 {
				t.Fatal("wallet or vault profile mismatch")
			}
			nevmCheck(t, cfg.CheckConfigForkOrder())
			testNEVMFrameBlocks(t, &cfg, &wallet, &proxy, filepath.Join(exports, label))
		})
	}
}

func testNEVMFrameBlocks(t *testing.T, cfg *params.ChainConfig, w *nevmWalletFixture, proxy *nevmProxyFixture, out string) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	tdb := triedb.NewDatabase(db, triedb.HashDefaults)
	defer tdb.Close()
	sdb := state.NewDatabase(tdb, state.NewCodeDB(db))
	initial, err := state.New(types.EmptyRootHash, sdb)
	nevmCheck(t, err)
	initial.SetBalance(w.Sender, uint256.MustFromDecimal(w.InitialBalance), tracing.BalanceIncreaseGenesisBalance)
	for addr, code := range map[common.Address]hexutil.Bytes{w.Factory: w.FactoryCode, w.Implementation: w.ImplementationCode, w.Vault: proxy.ProxyCode, proxy.Implementation: proxy.ImplementationCode} {
		if addr == (common.Address{}) || len(code) == 0 {
			t.Fatal("missing fixture code")
		}
		initial.SetCode(addr, code, tracing.CodeChangeGenesis)
		initial.SetNonce(addr, 1, tracing.NonceChangeGenesis)
	}
	for slot, value := range proxy.Storage {
		initial.SetState(w.Vault, slot, value)
	}
	first := cfg.NEVMFramesBlock.Uint64()
	root, err := initial.Commit(cfg.Rules(new(big.Int).SetUint64(first-1), true, 1790000100), first-1)
	nevmCheck(t, err)
	nevmCheck(t, tdb.Commit(root, false))
	prev := types.NewBlockWithHeader(&types.Header{
		Root: root, Number: new(big.Int).SetUint64(first - 1), GasLimit: 30_000_000, GasUsed: 15_000_000,
		BaseFee: big.NewInt(1e9), Time: 1790000100, Difficulty: new(big.Int),
		UncleHash: types.EmptyUncleHash, TxHash: types.EmptyTxsHash, ReceiptHash: types.EmptyReceiptsHash,
	})
	if cfg.IsNEVMFrames(prev.Number()) || !cfg.IsNEVMFrames(cfg.NEVMFramesBlock) {
		t.Fatal("incorrect local activation")
	}
	engine := beacon.New(ethash.NewFaker())
	defer engine.Close()
	genesis := core.DefaultSyscoinGenesisBlock()
	if w.ChainID == 5700 {
		genesis = core.DefaultTanenbaumGenesisBlock()
	}
	g := genesis.ToBlock()
	if g.Hash() != w.GenesisHash {
		t.Fatal("Pali genesis does not match Sysgeth")
	}
	rawdb.WriteHeader(db, g.Header())
	rawdb.WriteCanonicalHash(db, g.Hash(), 0)
	rawdb.WriteHeader(db, prev.Header())
	headers, err := core.NewHeaderChain(db, cfg, engine, func() bool { return false })
	nevmCheck(t, err)
	processor := core.NewStateProcessor(headers)
	validator := core.NewBlockValidator(cfg, nil)
	blocks, receipts := core.GenerateChain(cfg, prev, engine, db, len(w.Transactions), func(i int, b *core.BlockGen) {
		row := w.Transactions[i]
		var tx types.Transaction
		nevmCheck(t, tx.UnmarshalBinary(row.Raw))
		f := tx.FrameTx()
		if row.Kind != []string{"birth", "payment", "deposit"}[i] || f == nil || tx.Type() != types.FrameTxType ||
			f.ChainID.Cmp(cfg.ChainID) != 0 || f.Sender != w.Sender || row.Sender != w.Sender ||
			f.Nonce != []uint64{0, 2, 3}[i] || f.Nonce != row.Nonce || tx.FrameSigningHash() != row.SignatureHash || tx.Hash() != row.TxID || fmt.Sprint(tx.Gas()) != row.MaxGas {
			t.Fatalf("wrong signed %s identity", row.Kind)
		}
		if len(f.Frames) < 2 || f.Frames[0].Mode != types.FrameModeProof || f.Frames[0].Target == nil || *f.Frames[0].Target != vm.SHRINCSProofAddress ||
			f.Frames[0].ExecutionGas != []uint64{10100, 80100, 80100}[i] {
			t.Fatal("unexpected SHRINCS proof pricing")
		}
		if i == 0 {
			deployment := f.Frames[1]
			data := deployment.Data
			if deployment.Mode != types.FrameModeDefault || deployment.Target == nil || *deployment.Target != w.Factory ||
				len(data) <= 64 || crypto.Keccak256Hash(data[32:len(data)-32]) != w.CreationCodeHash ||
				common.Hash(data[len(data)-32:]) != w.InitialCommitment ||
				crypto.CreateAddress2(w.Factory, [32]byte(data[:32]), crypto.Keccak256(data[32:])) != w.Sender {
				t.Fatal("CREATE2 deployment does not bind the initial account")
			}
		}
		call := f.Frames[len(f.Frames)-1]
		if call.Mode != types.FrameModeSender || call.Target == nil || *call.Target != row.Target ||
			!bytes.Equal(call.Data, row.Data) || call.Value.String() != row.Value || call.Value.Uint64() != []uint64{0, 12345, 1e18}[i] ||
			!call.Value.IsUint64() || row.Target != []common.Address{w.Recipient, w.Recipient, w.Vault}[i] {
			t.Fatalf("unexpected signed %s destination", row.Kind)
		}
		b.SetPoS()
		b.SetCoinbase(common.HexToAddress("0x4444444444444444444444444444444444444444"))
		b.AddTx(&tx)
	})
	nevmCheck(t, os.MkdirAll(out, 0700))
	for i, b := range blocks {
		row := w.Transactions[i]
		rawdb.WriteBlock(db, b)
		rawdb.WriteReceipts(db, b.Hash(), b.NumberU64(), receipts[i])
		rs := rawdb.ReadReceipts(db, b.Hash(), b.NumberU64(), b.Time(), cfg)
		if len(rs) != 1 || len(b.Transactions()) != 1 || b.ParentHash() != prev.Hash() || b.NumberU64() != first+uint64(i) ||
			types.DeriveSha(b.Transactions(), trie.NewStackTrie(nil)) != b.TxHash() || types.DeriveSha(rs, trie.NewStackTrie(nil)) != b.ReceiptHash() {
			t.Fatalf("%s block or trie mismatch after persistence", row.Kind)
		}
		tx, rc := b.Transactions()[0], rs[0]
		nevmCheck(t, rc.ValidateFrameResults(tx))
		if rc.Status != types.ReceiptStatusSuccessful || rc.Payer == nil || *rc.Payer != w.Sender || rc.TxHash != tx.Hash() ||
			rc.BlockHash != b.Hash() || rc.TransactionIndex != 0 || rc.GasUsed != b.GasUsed() || rc.Bloom != b.Bloom() {
			t.Fatalf("%s receipt mismatch, results %+v", row.Kind, rc.FrameReceipts)
		}
		before, err := state.New(prev.Root(), sdb)
		nevmCheck(t, err)
		after, err := state.New(b.Root(), sdb)
		nevmCheck(t, err)
		if before.GetNonce(w.Sender) != row.Nonce || after.GetNonce(w.Sender) != uint64(i+2) ||
			(before.GetCodeSize(w.Sender) == 0) != (i == 0) || after.GetCodeSize(w.Sender) == 0 ||
			row.NextCommitment == (common.Hash{}) || after.GetState(w.Sender, common.Hash{}) != row.NextCommitment ||
			before.GetState(w.Sender, common.Hash{}) == row.NextCommitment {
			t.Fatalf("%s account creation, authorizing key or nonce mismatch", row.Kind)
		}
		// These transfers do not reclaim state. Both stateless signatures
		// exercise the calldata floor, while birth pays for CREATE2.
		execution, floor, _, err := tx.FrameTx().GasLimits()
		nevmCheck(t, err)
		var stateUsed uint64
		for _, fr := range rc.FrameReceipts {
			execution += fr.GasUsed.Execution
			stateUsed += fr.GasUsed.State
		}
		if stateUsed != []uint64{(45 + 2*64) * 1530, 120 * 1530, 64 * 1530}[i] || max(execution, floor)+stateUsed != rc.GasUsed {
			t.Fatalf("%s metering mismatch, execution=%d floor=%d state=%d gas=%d", row.Kind, execution, floor, stateUsed, rc.GasUsed)
		}
		price := new(big.Int).Add(b.BaseFee(), tx.GasTipCap())
		fee := new(big.Int).Mul(price, new(big.Int).SetUint64(rc.GasUsed))
		if fee.Cmp(tx.FrameTx().MaxFee) > 0 {
			fee.Set(tx.FrameTx().MaxFee)
		}
		burn := new(big.Int).Mul(b.BaseFee(), new(big.Int).SetUint64(rc.GasUsed))
		tip := new(big.Int).Sub(fee, burn)
		reward := new(big.Int).Sub(after.GetBalance(b.Coinbase()).ToBig(), before.GetBalance(b.Coinbase()).ToBig())
		if reward.Cmp(new(big.Int).Add(beacon.SyscoinBlockReward.ToBig(), tip)) != 0 {
			t.Fatalf("%s coinbase delta=%s tip=%s", row.Kind, reward, tip)
		}
		debit := new(big.Int).Sub(before.GetBalance(w.Sender).ToBig(), after.GetBalance(w.Sender).ToBig())
		credit := new(big.Int).Sub(after.GetBalance(row.Target).ToBig(), before.GetBalance(row.Target).ToBig())
		if fee.Sign() <= 0 || rc.FrameFeePaid == nil || fee.Cmp(rc.FrameFeePaid) != 0 || credit.Cmp(tx.Value()) != 0 ||
			debit.Cmp(new(big.Int).Add(fee, credit)) != 0 {
			t.Fatalf("%s native balance mismatch, fee=%s receipt=%s debit=%s credit=%s", row.Kind, fee, rc.FrameFeePaid, debit, credit)
		}
		if i != 0 && before.GetState(w.Sender, common.Hash{}) != w.Transactions[i-1].NextCommitment {
			t.Fatal("previous authorization key missing")
		}
		checkNEVMFrameEvents(t, w, proxy, rc, row, credit)
		if i == 0 {
			disabled := *cfg
			disabled.NEVMFramesBlock = nil
			if err := core.ValidateNEVMFrame(&disabled, prev.Header(), before, tx); !errors.Is(err, core.ErrTxTypeNotSupported) {
				t.Fatalf("unactivated transaction check: %v", err)
			}
		}
		nevmCheck(t, core.ValidateNEVMFrame(cfg, prev.Header(), before, tx))
		// A relayer cannot opt an authorized call into stricter semantics
		// after signing, even though the gas budget and wire size match.
		changed := tx.FrameTx()
		changed.Frames[len(changed.Frames)-1].Flags ^= types.FrameRequireTrue
		nevmCheck(t, changed.Validate())
		altered := types.NewTx(changed)
		if err := core.ValidateNEVMFrame(cfg, prev.Header(), before, altered); !errors.Is(err, core.ErrFrameAuthorization) {
			t.Fatalf("accepted modified return flag on signed %s: %v", row.Kind, err)
		}
		if before.IntermediateRoot(cfg.Rules(prev.Number(), true, prev.Time())) != prev.Root() || len(before.Logs()) != 0 {
			t.Fatal("authorization changed the parent state")
		}
		if err := core.ValidateNEVMFrame(cfg, b.Header(), after, tx); !errors.Is(err, core.ErrNonceTooLow) {
			t.Fatalf("already consumed nonce: %v", err)
		}
		replayNEVMFrame(t, processor, validator, b, before, w, proxy, row)
		exportNEVMFrameBlock(t, cfg, w, b, rs, row, out)
		t.Logf("%s block=%d tx=%s gas=%d execution=%d floor=%d state=%d feeWei=%s tipWei=%s deliveredWei=%s nonce=%d logs=%d", row.Kind, b.NumberU64(), tx.Hash(), b.GasUsed(), execution, floor, stateUsed, fee, tip, credit, after.GetNonce(w.Sender), len(rc.Logs))
		prev = b
	}
}

func checkNEVMFrameEvents(t *testing.T, w *nevmWalletFixture, proxy *nevmProxyFixture, rc *types.Receipt, row nevmSignedCall, value *big.Int) {
	t.Helper()
	logs := rc.FrameReceipts[len(rc.FrameReceipts)-1].Logs
	if row.Kind == "birth" {
		if len(logs) != 0 {
			t.Fatal("zero-value call emitted a log")
		}
		return
	}
	want := 1
	if row.Kind == "deposit" {
		want++
	}
	if len(logs) != want {
		t.Fatalf("unexpected sender frame logs %d, want %d", len(logs), want)
	}
	transfer := logs[0]
	topics := []common.Hash{crypto.Keccak256Hash([]byte("Transfer(address,address,uint256)")), common.BytesToHash(w.Sender[:]), common.BytesToHash(row.Target[:])}
	if transfer.Address != common.HexToAddress("0xfffffffffffffffffffffffffffffffffffffffe") ||
		!slices.Equal(transfer.Topics, topics) || !bytes.Equal(transfer.Data, common.BigToHash(value).Bytes()) {
		t.Fatal("native transfer log mismatch")
	}
	if row.Kind == "deposit" {
		topics = []common.Hash{crypto.Keccak256Hash([]byte("TokenFreezeP2MR(uint64,address,uint256,bytes32)")), common.BigToHash(big.NewInt(123456)), common.BytesToHash(w.Sender[:])}
		data := append(common.BigToHash(big.NewInt(100000000)).Bytes(), w.Commitment[:]...)
		if !slices.Equal(proxy.Log.Topics[:2], topics[:2]) || logs[1].Address != w.Vault ||
			!slices.Equal(logs[1].Topics, topics) || !bytes.Equal(logs[1].Data, data) || rc.Logs[len(rc.Logs)-1] != logs[1] {
			t.Fatal("vault event must bind sender, amount and payment commitment")
		}
	}
}

// Replay through the block processor. A successful event alone cannot
// distinguish the post-cutover proxy from a vault permitting legacy deposits.
func replayNEVMFrame(t *testing.T, processor *core.StateProcessor, validator *core.BlockValidator, b *types.Block, db *state.StateDB, w *nevmWalletFixture, proxy *nevmProxyFixture, row nevmSignedCall) {
	t.Helper()
	tx := b.Transactions()[0]
	request := bytes.Join([][]byte{common.BytesToHash(w.Sender[:]).Bytes(), common.BytesToHash(w.Vault[:]).Bytes(), common.BigToHash(tx.Value()).Bytes(), crypto.Keccak256(row.Data)}, nil)
	var delegate, calls, replies int
	precompileDepth := -1
	hooks := &tracing.Hooks{
		OnEnter: func(depth int, typ byte, from, to common.Address, input []byte, gas uint64, value *big.Int) {
			if from == w.Vault && to == proxy.Implementation && vm.OpCode(typ) == vm.DELEGATECALL && bytes.Equal(row.Data, input) {
				delegate++
			}
			if to == (common.Address{19: 0x68}) {
				if from != w.Vault || vm.OpCode(typ) != vm.STATICCALL || !bytes.Equal(request, input) {
					t.Fatal("incorrect vault authorization call")
				}
				calls++
				precompileDepth = depth
			}
		},
		OnExit: func(depth int, output []byte, gas uint64, err error, reverted bool) {
			if depth == precompileDepth {
				if err != nil || reverted || !bytes.Equal(output, common.BigToHash(big.NewInt(1)).Bytes()) {
					t.Fatal("vault authorization failed")
				}
				replies++
				precompileDepth = -1
			}
		},
	}
	result, err := processor.Process(context.Background(), b, db, nil, nil, vm.Config{Tracer: hooks}, nil, nil)
	nevmCheck(t, err)
	nevmCheck(t, validator.ValidateState(b, db, result, false, nil))
	if row.Kind != "deposit" {
		if delegate != 0 || calls != 0 || replies != 0 {
			t.Fatal("vault authorization used outside a deposit")
		}
		return
	}
	if delegate != 1 || calls != 1 || replies != 1 {
		t.Fatalf("replay mismatch with delegate=%d authorization=%d replies=%d", delegate, calls, replies)
	}
	t.Logf("proxy=%s implementation=%s staticcall=0x68 request=%s verdict=1", w.Vault, proxy.Implementation, hexutil.Encode(request))
}

// The in-process RPC server uses the normal block and receipt serializers.
// No HTTP listener or external chain is required.
type nevmFrameBackend struct {
	ethapi.Backend
	cfg      *params.ChainConfig
	block    *types.Block
	receipts types.Receipts
}

func (f *nevmFrameBackend) ChainConfig() *params.ChainConfig { return f.cfg }
func (f *nevmFrameBackend) BlockByNumber(_ context.Context, n rpc.BlockNumber) (*types.Block, error) {
	if uint64(n) != f.block.NumberU64() {
		return nil, fmt.Errorf("unexpected block number %d", n)
	}
	return f.block, nil
}
func (f *nevmFrameBackend) BlockByNumberOrHash(_ context.Context, ref rpc.BlockNumberOrHash) (*types.Block, error) {
	if hash, ok := ref.Hash(); !ok || hash != f.block.Hash() {
		return nil, fmt.Errorf("unexpected block selector %v", ref)
	}
	return f.block, nil
}
func (f *nevmFrameBackend) GetReceipts(_ context.Context, h common.Hash) (types.Receipts, error) {
	if h != f.block.Hash() {
		return nil, fmt.Errorf("unexpected receipt block %s", h)
	}
	return f.receipts, nil
}

func exportNEVMFrameBlock(t *testing.T, cfg *params.ChainConfig, w *nevmWalletFixture, b *types.Block, rs types.Receipts, row nevmSignedCall, out string) {
	t.Helper()
	server := rpc.NewServer()
	defer server.Stop()
	nevmCheck(t, server.RegisterName("eth", ethapi.NewBlockChainAPI(&nevmFrameBackend{nil, cfg, b, rs})))
	client := rpc.DialInProc(server)
	defer client.Close()
	var block, receipts json.RawMessage
	nevmCheck(t, client.Call(&block, "eth_getBlockByNumber", hexutil.EncodeUint64(b.NumberU64()), true))
	nevmCheck(t, client.Call(&receipts, "eth_getBlockReceipts", b.Hash()))
	var body struct {
		Hash         common.Hash
		Transactions []struct {
			Raw          hexutil.Bytes
			Hash         common.Hash
			From         common.Address
			FrameProfile string
		}
	}
	var rcs types.Receipts
	var feeAssets []struct{ FrameFeeAsset struct{ Kind string } }
	nevmCheck(t, json.Unmarshal(receipts, &feeAssets))
	nevmCheck(t, json.Unmarshal(block, &body))
	nevmCheck(t, json.Unmarshal(receipts, &rcs))
	if len(body.Transactions) != 1 || body.Hash != b.Hash() || body.Transactions[0].Hash != row.TxID ||
		!bytes.Equal(body.Transactions[0].Raw, row.Raw) || body.Transactions[0].From != w.Sender ||
		body.Transactions[0].FrameProfile != "eip8141" || len(feeAssets) != 1 || feeAssets[0].FrameFeeAsset.Kind != "nativeSys" ||
		len(rcs) != 1 || rcs[0].Payer == nil || *rcs[0].Payer != w.Sender || rcs[0].FrameFeePaid == nil ||
		rcs[0].FrameFeePaid.Cmp(rs[0].FrameFeePaid) != 0 || types.DeriveSha(rcs, trie.NewStackTrie(nil)) != b.ReceiptHash() {
		t.Fatal("RPC block or receipt mismatch")
	}
	header, err := rlp.EncodeToBytes(b.Header())
	nevmCheck(t, err)
	rc, err := rs[0].MarshalBinary()
	nevmCheck(t, err)
	data := map[string]any{"chainId": w.ChainID, "block": block, "receipts": receipts, "txHash": row.TxID, "raw": row.Raw,
		"mpt": map[string]hexutil.Bytes{"header": header, "transaction": row.Raw, "receipt": rc}}
	if row.Kind == "deposit" {
		data["commitment"], data["freezer"], data["amount"], data["assetGuid"], data["vault"] = w.Commitment, w.Sender, "100000000", "123456", w.Vault
	}
	blob, err := json.MarshalIndent(data, "", "  ")
	nevmCheck(t, err)
	nevmCheck(t, os.WriteFile(filepath.Join(out, row.Kind+".json"), append(blob, '\n'), 0600))
}
