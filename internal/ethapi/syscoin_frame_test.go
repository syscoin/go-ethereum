// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: NEVM profile discovery and proof reconstruction controls.

package ethapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/ethereum/go-ethereum/trie"
)

// The current header can be ahead of the executed block during sync. Expose
// only the methods needed for a single snapshot of the latter and block zero.
type frameStatusBackend struct {
	Backend
	cfg           *params.ChainConfig
	head, genesis *types.Header
	heads, zeros  int
	readErr       error
}

func (b *frameStatusBackend) ChainConfig() *params.ChainConfig { return b.cfg }
func (b *frameStatusBackend) CurrentBlock() *types.Header {
	b.heads++
	return b.head
}
func (b *frameStatusBackend) HeaderByNumber(_ context.Context, n rpc.BlockNumber) (*types.Header, error) {
	if n != 0 {
		return nil, errors.New("expected genesis number, not tag")
	}
	b.zeros++
	return b.genesis, b.readErr
}

func TestNEVMFrameStatus(t *testing.T) {
	for _, network := range []struct {
		name, id string
		genesis  *core.Genesis
		hash     common.Hash
	}{
		{"Syscoin", "0x39", core.DefaultSyscoinGenesisBlock(), params.SyscoinGenesisHash},
		{"Tanenbaum", "0x1644", core.DefaultTanenbaumGenesisBlock(), params.TanenbaumGenesisHash},
	} {
		t.Run(network.name, func(t *testing.T) {
			cfg := *network.genesis.Config
			zero := network.genesis.ToBlock().Header()
			if zero.Hash() != network.hash {
				t.Fatal("genesis fixture drift")
			}
			b := &frameStatusBackend{cfg: &cfg, genesis: zero}
			server := rpc.NewServer()
			defer server.Stop()
			if err := server.RegisterName("eth", NewBlockChainAPI(b)); err != nil {
				t.Fatal(err)
			}
			client := rpc.DialInProc(server)
			defer client.Close()
			for _, tc := range []struct {
				name   string
				fork   *big.Int
				height int64
				active bool
			}{
				{"unscheduled", nil, 1000001, false},
				{"before", big.NewInt(1000000), 999999, false},
				{"at fork", big.NewInt(1000000), 1000000, true},
				{"after", big.NewInt(1000000), 1000001, true},
				{"reverted below", big.NewInt(1000000), 999999, false},
				{"Liberty not reached", big.NewInt(2), 2, false},
				{"genesis", nil, 0, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					cfg.NEVMFramesBlock = tc.fork
					b.heads, b.zeros = 0, 0
					b.head = &types.Header{Number: big.NewInt(tc.height), Difficulty: big.NewInt(1)}
					reads := 1
					if tc.height == 0 {
						b.head = zero
						reads = 0
					}
					var got map[string]any
					if err := client.Call(&got, "eth_getFrameStatus"); err != nil {
						t.Fatal(err)
					}
					want := map[string]any{
						"chainId": network.id, "genesisHash": network.hash.Hex(),
						"blockNumber": hexutil.EncodeUint64(uint64(tc.height)), "blockHash": b.head.Hash().Hex(),
						"type": "0x6", "frameProfile": "eip8141", "frameFeeAsset": map[string]any{"kind": "nativeSys"}, "active": tc.active,
					}
					if !reflect.DeepEqual(got, want) || b.heads != 1 || b.zeros != reads {
						t.Fatalf("status %#v; expected %#v, reads=%d/%d", got, want, b.heads, b.zeros)
					}
				})
			}
		})
	}
}

func TestNEVMFrameStatusUnavailable(t *testing.T) {
	cfg := *params.SyscoinChainConfig
	cfg.NEVMFramesBlock = big.NewInt(1000000)
	valid := func() *frameStatusBackend {
		c := cfg
		return &frameStatusBackend{cfg: &c, head: &types.Header{Number: big.NewInt(1000000)}, genesis: &types.Header{Number: big.NewInt(0)}}
	}
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		change func(*frameStatusBackend)
	}{
		{"different chain", func(b *frameStatusBackend) { b.cfg.ChainID = big.NewInt(5757) }},
		{"large chain", func(b *frameStatusBackend) { b.cfg.ChainID = new(big.Int).SetBit(big.NewInt(57), 64, 1) }},
		{"missing head", func(b *frameStatusBackend) { b.head = nil }},
		{"missing genesis", func(b *frameStatusBackend) { b.genesis = nil }},
		{"pruned substitute", func(b *frameStatusBackend) { b.genesis.Number = big.NewInt(30) }},
		{"genesis read failed", func(b *frameStatusBackend) { b.readErr = errors.New("read failed") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := valid()
			tc.change(b)
			if got, err := NewBlockChainAPI(b).GetFrameStatus(ctx); err == nil || got != nil {
				t.Fatalf("unexpected status %#v: %v", got, err)
			}
		})
	}
	b := valid()
	got, err := NewBlockChainAPI(b).GetFrameStatus(ctx)
	if err != nil || got["genesisHash"] != b.genesis.Hash() || got["genesisHash"] == params.SyscoinGenesisHash {
		t.Fatal("must report actual genesis, even if a custom chain reuses an ID")
	}
}

func TestFrameBlockProofLeaves(t *testing.T) {
	addr := common.Address{7}
	legacy := types.NewTx(&types.LegacyTx{To: &addr, Gas: 21000, GasPrice: big.NewInt(2)})
	typed := types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(57), To: &addr, Gas: 21000, GasFeeCap: big.NewInt(2), GasTipCap: big.NewInt(1)})
	frame := testRPCFrame(big.NewInt(1000000))
	if err := frame.FrameTx().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		txs     types.Transactions
		withRaw bool
	}{
		{"ordinary", types.Transactions{legacy, typed}, false},
		{"mixed", types.Transactions{legacy, typed, frame}, true},
		{"Frame first", types.Transactions{frame, typed, legacy}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := *params.SyscoinChainConfig
			cfg.NEVMFramesBlock = big.NewInt(1000000)
			block := types.NewBlock(&types.Header{Number: big.NewInt(1000000), Difficulty: big.NewInt(1), BaseFee: big.NewInt(1)}, &types.Body{Transactions: tc.txs}, nil, trie.NewStackTrie(nil))
			raw, err := json.Marshal(RPCMarshalBlock(block, true, true, &cfg))
			if err != nil {
				t.Fatal(err)
			}
			var out struct {
				TransactionsRoot common.Hash
				Transactions     []RPCTransaction
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
			if len(out.Transactions) != len(tc.txs) {
				t.Fatal("missing block transactions")
			}
			ids := RPCMarshalBlock(block, true, false, &cfg)["transactions"].([]interface{})
			var round types.Transactions
			for i, tx := range tc.txs {
				projected := out.Transactions[i]
				if projected.Hash != tx.Hash() || *projected.BlockHash != block.Hash() || projected.BlockNumber.ToInt().Cmp(block.Number()) != 0 || int(*projected.TransactionIndex) != i || ids[i] != tx.Hash() {
					t.Fatalf("incorrect transaction identity at %d", i)
				}
				if !tc.withRaw {
					if projected.Raw != nil {
						t.Fatal("ordinary block response expanded")
					}
					continue
				}
				var want bytes.Buffer
				tc.txs.EncodeIndex(i, &want)
				if !bytes.Equal(projected.Raw, want.Bytes()) {
					t.Fatalf("incorrect transaction trie leaf at %d", i)
				}
				decoded := new(types.Transaction)
				if err := decoded.UnmarshalBinary(projected.Raw); err != nil || decoded.Hash() != tx.Hash() {
					t.Fatalf("transaction %d: %v", i, err)
				}
				round = append(round, decoded)
			}
			if tc.withRaw && types.DeriveSha(round, trie.NewStackTrie(nil)) != out.TransactionsRoot {
				t.Fatal("transaction root mismatch")
			}
		})
	}
}

func testRPCFrame(maxFee *big.Int) *types.Transaction {
	addr := common.Address{7}
	return types.NewTx(&types.FrameTx{ChainID: big.NewInt(57), Sender: common.Address{1}, MaxFee: maxFee, Tip: big.NewInt(1),
		Frames: []types.Frame{
			{Mode: types.FrameModeVerify, Flags: types.FrameApproveExecution | types.FrameApprovePayment, ExecutionGas: 80000},
			{Mode: types.FrameModeSender, Target: &addr, ExecutionGas: 90000, Value: big.NewInt(42)},
		},
	})
}

type frameSubmitBackend struct {
	testBackend
	cfg *params.ChainConfig
	cap float64
}

func (b *frameSubmitBackend) ChainConfig() *params.ChainConfig { return b.cfg }
func (b *frameSubmitBackend) CurrentBlock() *types.Header {
	return &types.Header{Number: b.cfg.NEVMFramesBlock}
}
func (b *frameSubmitBackend) RPCTxFeeCap() float64 { return b.cap }
func (b *frameSubmitBackend) TxPoolContent() (map[common.Address][]*types.Transaction, map[common.Address][]*types.Transaction) {
	return map[common.Address][]*types.Transaction{b.sentTx.FrameTx().Sender: {b.sentTx}}, nil
}

func TestFrameSubmissionFee(t *testing.T) {
	cfg := *params.SyscoinChainConfig
	cfg.NEVMFramesBlock = big.NewInt(1000000)
	b := &frameSubmitBackend{cfg: &cfg, cap: 1}
	api := NewTransactionAPI(b, new(AddrLocker))
	send := func(fee int64) (common.Hash, error) {
		t.Helper()
		tx := testRPCFrame(big.NewInt(fee))
		raw, err := tx.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return api.SendRawTransaction(t.Context(), raw)
	}
	// Rounding down to a per-gas price or converting to floating-point SYS
	// would both let the extra wei through. Transferred value is separate.
	if h, err := send(params.Ether + 1); err == nil || !strings.Contains(err.Error(), "exceeds the configured cap") || h != (common.Hash{}) || b.sentTx != nil {
		t.Fatalf("over-cap transaction reached backend: %v, %v", h, err)
	}
	want := testRPCFrame(big.NewInt(params.Ether))
	if h, err := send(params.Ether); err != nil || h != want.Hash() || b.sentTxHash != h {
		t.Fatalf("wrong result at fee boundary: %v, %v", h, err)
	}
	if got := NewTxPoolAPI(b).Inspect()["pending"][want.FrameTx().Sender.Hex()]["0"]; got != "Frame: 42 wei + up to 1000000000000000000 wei fee" {
		t.Fatalf("incorrect pending summary %q", got)
	}
	b.cap = 0
	if _, err := send(params.Ether + 1); err != nil {
		t.Fatalf("disabled fee cap: %v", err)
	}
}
