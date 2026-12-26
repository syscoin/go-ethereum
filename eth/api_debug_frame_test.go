// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Frame prefix replay and tracing.

package eth

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/tracers"
	_ "github.com/ethereum/go-ethereum/eth/tracers/native"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
)

// The account accepts a synthetic verification frame, so the test exercises
// real SENDER transfers and fee payment without depending on external keys.
func TestSyscoinDebugFrameReplay(t *testing.T) {
	cfg := *params.AllEthashProtocolChanges
	cfg.ChainID = big.NewInt(57)
	cfg.SyscoinBlock, cfg.NexusBlock = big.NewInt(0), big.NewInt(0)
	cfg.LibertyBlock, cfg.NEVMFramesBlock = big.NewInt(0), big.NewInt(1)
	sender, recipient, reject := common.Address{1}, common.Address{2}, common.Address{3}
	const approval = types.FrameApproveExecution | types.FrameApprovePayment
	approve := []byte{byte(vm.PUSH1), approval, byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.APPROVE)}
	genesis := &core.Genesis{Config: &cfg, GasLimit: 5_000_000, Alloc: types.GenesisAlloc{
		sender:                          {Balance: big.NewInt(params.Ether), Code: approve},
		recipient:                       {Balance: big.NewInt(1), Code: common.FromHex("60006000a000")},
		crypto.CreateAddress(sender, 0): {Balance: big.NewInt(1)},
		reject:                          {Balance: big.NewInt(1), Code: common.FromHex("60006000fd")},
	}}
	newTx := func(nonce uint64, target common.Address) *types.Transaction {
		return types.NewTx(&types.FrameTx{ChainID: cfg.ChainID, Nonce: nonce, Sender: sender, MaxFee: big.NewInt(1e16), Tip: big.NewInt(100), Frames: []types.Frame{
			{Mode: types.FrameModeVerify, Flags: approval, ExecutionGas: 80000},
			{Mode: types.FrameModeSender, Target: &target, ExecutionGas: 90000, Value: big.NewInt(42)},
		}})
	}
	engine := ethash.NewFaker()
	genDB, blocks, receipts := core.GenerateChainWithGenesis(genesis, engine, 1, func(_ int, b *core.BlockGen) {
		b.AddTx(newTx(0, recipient))
		// Roll back a successful sibling and its log. A later independent
		// transfer emits an identical log and succeeds despite aggregate failure.
		f := newTx(1, recipient).FrameTx()
		f.Frames[1].Flags = types.FrameAtomicBatch
		f.Frames = append(f.Frames, types.Frame{Mode: types.FrameModeSender, Target: &reject, ExecutionGas: 90000}, newTx(1, recipient).FrameTx().Frames[1])
		b.AddTx(types.NewTx(f))
	})
	defer genDB.Close()
	db := newNEVMTestMemoryDatabase()
	defer db.Close()
	chain, err := core.NewBlockChain(db, genesis, engine, core.DefaultConfig().WithStateScheme(rawdb.HashScheme))
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	block := blocks[0]
	eth := &Ethereum{chainDb: db, blockchain: chain, engine: engine}
	api := &EthAPIBackend{eth: eth}
	tx, _, s, release, err := api.StateAtTransaction(t.Context(), block, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	rs := receipts[0]
	if len(rs) != 2 || rs[0].Status != 1 || rs[1].Status != 0 || rs[0].FrameFeePaid == nil || rs[1].FrameFeePaid == nil {
		t.Fatalf("unexpected generated receipts: %+v", rs)
	}
	want := new(big.Int).Sub(big.NewInt(params.Ether-42), rs[0].FrameFeePaid)
	if tx.Hash() != rs[1].TxHash || s.GetNonce(sender) != 1 || s.GetBalance(recipient).Uint64() != 43 || s.GetBalance(sender).ToBig().Cmp(want) != 0 {
		t.Fatalf("wrong prefix state, nonce %d, balances %v/%v, want sender %v", s.GetNonce(sender), s.GetBalance(sender), s.GetBalance(recipient), want)
	}
	blob, err := rlp.EncodeToBytes(block)
	if err != nil {
		t.Fatal(err)
	}
	traces, err := tracers.NewAPI(api).TraceBlock(t.Context(), blob, nil)
	if err != nil || len(traces) != len(rs) {
		t.Fatalf("trace count %d: %v", len(traces), err)
	}
	for i, trace := range traces {
		var result struct {
			Gas    uint64
			Failed bool
		}
		payload, err := json.Marshal(trace.Result)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(payload, &result); err != nil || trace.Error != "" || trace.TxHash != rs[i].TxHash || result.Gas != rs[i].GasUsed || result.Failed != (rs[i].Status == 0) {
			t.Errorf("trace %d: %+v, %v, want gas %d status %d", i, result, err, rs[i].GasUsed, rs[i].Status)
		}
	}
	for _, name := range []string{"callTracer", "flatCallTracer", "prestateTracer"} {
		t.Run(name, func(t *testing.T) {
			cfg := &tracers.TraceConfig{Tracer: &name}
			if name == "callTracer" {
				cfg.TracerConfig = json.RawMessage(`{"withLog":true}`)
			}
			traces, err := tracers.NewAPI(api).TraceBlock(t.Context(), blob, cfg)
			if err != nil || len(traces) != 2 {
				t.Fatalf("trace count %d: %v", len(traces), err)
			}
			raw, err := json.Marshal(traces[1].Result)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "callTracer":
				var root struct {
					Type, Error string
					From        common.Address
					To          *common.Address
					GasUsed     hexutil.Uint64
					Calls       []struct {
						To    common.Address
						Error string
						Logs  []struct {
							Address common.Address
							Index   hexutil.Uint
						}
					}
				}
				if err := json.Unmarshal(raw, &root); err != nil || root.Type != "FRAME" || root.From != sender || root.To != nil || uint64(root.GasUsed) != rs[1].GasUsed || root.Error == "" || len(root.Calls) != 4 || root.Calls[1].To != recipient || len(root.Calls[1].Logs) != 0 || root.Calls[2].Error == "" || len(root.Calls[3].Logs) != len(rs[1].Logs) {
					t.Fatalf("wrong Frame aggregate or log binding: %s, %v", raw, err)
				}
				for i, l := range root.Calls[3].Logs {
					if want := rs[1].Logs[i]; l.Address != want.Address || uint(l.Index) != want.Index {
						t.Fatalf("wrong surviving log index/address at %d: %+v", i, l)
					}
				}
			case "flatCallTracer":
				var flat []struct {
					Type      string
					Subtraces int
				}
				if err := json.Unmarshal(raw, &flat); err != nil || len(flat) != 5 || flat[0].Type != "frame" || flat[0].Subtraces != 4 {
					t.Fatalf("wrong flat Frame trace: %s, %v", raw, err)
				}
			case "prestateTracer":
				first, err := json.Marshal(traces[0].Result)
				if err != nil {
					t.Fatal(err)
				}
				var accounts map[common.Address]json.RawMessage
				if err := json.Unmarshal(first, &accounts); err != nil || accounts[sender] == nil || accounts[recipient] == nil || accounts[crypto.CreateAddress(sender, 0)] != nil {
					t.Fatalf("wrong accounts: %s, %v", first, err)
				}
			}
		})
	}
}
