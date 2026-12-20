// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package miner

import (
	"context"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/consensus/misc/eip1559"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/txpool/legacypool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

// SYSCOIN: enable only the synthetic chain's Frame fork, starting at block 1.
// The in-memory chain and pool share the actual parent state and next base fee.
func newFrameMiner(t *testing.T, config params.ChainConfig, alloc types.GenesisAlloc) *Miner {
	t.Helper()
	config.LondonBlock, config.RolluxBlock, config.ShanghaiBlock = common.Big0, common.Big0, common.Big0
	config.NexusBlock, config.LibertyBlock, config.NEVMFramesBlock = common.Big0, common.Big0, common.Big1
	genesis := &core.Genesis{Config: &config, Alloc: alloc, BaseFee: big.NewInt(params.InitialBaseFee), GasLimit: 30000000, Difficulty: common.Big1}
	db := &syscoinPendingTestDB{Database: rawdb.NewMemoryDatabase()}
	engine := beacon.New(ethash.NewFaker())
	t.Cleanup(func() { engine.Close(); db.Close() })
	chain, err := core.NewBlockChain(db, genesis, engine, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(chain.Stop)
	pool, err := txpool.New(1, chain, []txpool.SubPool{legacypool.New(testTxPoolConfig, chain)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	settings := testConfig
	settings.GasCeil, settings.GasPrice = genesis.GasLimit, big.NewInt(1)
	return New(NewMockBackend(chain, pool), settings, engine)
}

func TestNEVMFrameTemplateFees(t *testing.T) {
	sender := common.HexToAddress("0xfe0001")
	m := newFrameMiner(t, *params.SyscoinChainConfig, types.GenesisAlloc{sender: {Balance: big.NewInt(1e18), Nonce: 1, Code: common.FromHex("60035f5faa")}})
	h := m.chain.CurrentBlock()
	base := eip1559.CalcBaseFee(m.chainConfig, h)
	f := &types.FrameTx{ChainID: m.chainConfig.ChainID, Sender: sender, Nonce: 1, Tip: big.NewInt(500000000), Frames: []types.Frame{{Mode: types.FrameModeVerify, Flags: 3, ExecutionGas: 5000}}}
	units := new(big.Int).SetUint64(types.NewTx(f).Gas())
	f.MaxFee = new(big.Int).Add(base, common.Big1)
	f.MaxFee.Mul(f.MaxFee, units).Add(f.MaxFee, common.Big1)
	tx := types.NewTx(f)
	if tx.Gas() >= params.TxGas {
		t.Fatal("test requires sub-21000 Frame")
	}
	if err := m.txpool.Add([]*types.Transaction{tx}, true)[0]; err != nil {
		t.Fatal(err)
	}
	p := &generateParams{timestamp: h.Time + 1, coinbase: common.Address{0: 44}}
	env, err := m.prepareWork(context.Background(), p, false)
	if err != nil {
		t.Fatal(err)
	}
	defer env.discard()
	env.gasPool = core.NewGasPool(tx.Gas())
	if err := m.fillTransactions(context.Background(), nil, env); err != nil || len(env.txs) != 1 {
		t.Fatalf("low remaining gas excluded valid Frame: %v", err)
	}
	result := m.generateWork(context.Background(), p, false)
	if result.err != nil || len(result.receipts) != 1 {
		t.Fatalf("template: %v", result.err)
	}
	r := result.receipts[0]
	if r.FrameFeePaid == nil || r.FrameFeePaid.Cmp(f.MaxFee) != 0 || r.GasUsed >= tx.Gas() {
		t.Fatalf("cap not binding in fixture: paid=%v used=%d cap=%v", r.FrameFeePaid, r.GasUsed, f.MaxFee)
	}
	// SYSCOIN: the template must report the execution price and still
	// credit the miner with the entire settled tip, including any remainder.
	if want := new(big.Int).Add(base, common.Big1); r.EffectiveGasPrice == nil || r.EffectiveGasPrice.Cmp(want) != 0 {
		t.Fatalf("template price %v, want %v", r.EffectiveGasPrice, want)
	}
	expected := new(big.Int).Mul(base, new(big.Int).SetUint64(r.GasUsed))
	expected.Sub(f.MaxFee, expected)
	if result.fees.Cmp(expected) != 0 {
		t.Fatalf("template fees %v, want %v", result.fees, expected)
	}
	r.FrameFeePaid = nil
	if got := totalFees(result.block, result.receipts); got.Cmp(expected) != 0 {
		t.Fatalf("exact charge reconstructed as %v, want %v", got, expected)
	}
}

func TestNEVMFramePaliTemplates(t *testing.T) {
	dir := os.Getenv("NEVM_FRAME_INTEGRATION_DIR")
	if dir == "" {
		dir = filepath.Join("..", "core", "testdata", "nevm-frames")
	}
	load := func(name string, out any) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, out); err != nil {
			t.Fatal(err)
		}
	}
	var proxy struct {
		Height                        uint64
		Implementation                common.Address
		ProxyCode, ImplementationCode hexutil.Bytes
		Storage                       map[common.Hash]common.Hash
	}
	load("proxy-fixture", &proxy)
	for _, cfg := range []*params.ChainConfig{params.SyscoinChainConfig, params.TanenbaumChainConfig} {
		t.Run(cfg.ChainID.String(), func(t *testing.T) {
			var wallet struct {
				Sender, Factory, Implementation, Recipient, Vault common.Address
				FactoryCode, ImplementationCode                   hexutil.Bytes
				InitialBalance                                    string
				Transactions                                      []struct {
					Kind string
					Raw  hexutil.Bytes
					TxID common.Hash
				}
			}
			load("nevm-"+cfg.ChainID.String(), &wallet)
			initial, ok := new(big.Int).SetString(wallet.InitialBalance, 10)
			if !ok || wallet.Vault != cfg.VaultManagerV2 || len(wallet.Transactions) != 3 {
				t.Fatal("invalid fixture")
			}
			// Match the synthetic proxy's schedule on our local copy only.
			simulated := *cfg
			simulated.VaultMigrationBlock = new(big.Int).SetUint64(proxy.Height)
			m := newFrameMiner(t, simulated, types.GenesisAlloc{
				wallet.Sender:         {Balance: initial},
				wallet.Factory:        {Nonce: 1, Balance: new(big.Int), Code: wallet.FactoryCode},
				wallet.Implementation: {Nonce: 1, Balance: new(big.Int), Code: wallet.ImplementationCode},
				wallet.Vault:          {Nonce: 1, Balance: new(big.Int), Code: proxy.ProxyCode, Storage: proxy.Storage},
				proxy.Implementation:  {Nonce: 1, Balance: new(big.Int), Code: proxy.ImplementationCode},
			})
			commit := func(block *types.Block) {
				t.Helper()
				// Core supplies transient connect metadata in production.
				// Here the synthetic block height only identifies that input.
				block.NevmBlockConnect = &types.NEVMBlockConnect{
					Block: block, Sysblockhash: string(common.BigToHash(block.Number()).Bytes()),
					Diff: new(wire.NEVMAddressDiff),
				}
				if _, err := m.chain.InsertChain(types.Blocks{block}); err != nil {
					t.Fatalf("import %d: %v", block.NumberU64(), err)
				}
				if err := m.txpool.Sync(); err != nil {
					t.Fatal(err)
				}
			}
			build := func(empty bool) *newPayloadResult {
				t.Helper()
				work := m.generateWork(context.Background(), &generateParams{timestamp: m.chain.CurrentBlock().Time + 1, coinbase: common.Address{0: 44}, noTxs: empty}, false)
				if work.err != nil {
					t.Fatal(work.err)
				}
				return work
			}
			for i, row := range wallet.Transactions {
				var tx types.Transaction
				if err := tx.UnmarshalBinary(row.Raw); err != nil {
					t.Fatal(err)
				}
				if row.Kind != []string{"birth", "payment", "deposit"}[i] || tx.Hash() != row.TxID {
					t.Fatal("wrong signed fixture")
				}
				if i == 0 {
					changed := tx.FrameTx()
					proof := changed.Frames[0].Data
					proof[len(proof)-1] ^= 1
					if err := m.txpool.Add([]*types.Transaction{types.NewTx(changed)}, true)[0]; err == nil {
						t.Fatal("invalid authorization admitted")
					}
				}
				if err := m.txpool.Add([]*types.Transaction{&tx}, true)[0]; err != nil {
					t.Fatalf("%s admission: %v", row.Kind, err)
				}
				if row.Kind == "deposit" {
					// The proxy fixture enables P2MR at height 7. An early template
					// charges a reverted call. Discard it and keep the signed order
					// pending across empty blocks until the exact switch height.
					early := build(false)
					if proxy.Height != 7 || len(early.receipts) != 1 || early.receipts[0].Status != types.ReceiptStatusFailed || early.fees.Sign() <= 0 || early.stateDB.GetBalance(wallet.Vault).Sign() != 0 {
						t.Fatal("expected a charged revert before proxy activation")
					}
					for m.chain.CurrentBlock().Number.Uint64()+1 < proxy.Height {
						commit(build(true).block)
						if !m.txpool.Has(row.TxID) {
							t.Fatal("valid approval lost while waiting for vault")
						}
					}
				}
				result := build(false)
				if result.err != nil || len(result.receipts) != 1 || result.block.Transactions()[0].Hash() != row.TxID {
					t.Fatalf("%s template: %v", row.Kind, result.err)
				}
				r := result.receipts[0]
				if err := r.ValidateFrameResults(&tx); err != nil || r.Status != types.ReceiptStatusSuccessful || r.Payer == nil || *r.Payer != wallet.Sender || r.FrameFeePaid == nil {
					t.Fatalf("%s receipt: %v", row.Kind, err)
				}
				expected := new(big.Int).Mul(result.block.BaseFee(), new(big.Int).SetUint64(r.GasUsed))
				expected.Sub(r.FrameFeePaid, expected)
				if expected.Sign() <= 0 || expected.Cmp(result.fees) != 0 {
					t.Fatal("incorrect template fees")
				}
				commit(result.block)
				if m.txpool.Has(row.TxID) || m.txpool.Nonce(wallet.Sender) != uint64(i+2) {
					t.Fatalf("%s pending after import", row.Kind)
				}
				if row.Kind == "deposit" && (result.block.NumberU64() != proxy.Height || result.stateDB.GetBalance(wallet.Vault).Uint64() != 1e18 || len(r.FrameReceipts[len(r.FrameReceipts)-1].Logs) != 2) {
					t.Fatal("deposit not reflected on the activation block")
				}
				t.Logf("%s %s gas=%d paid=%v miner=%v", row.Kind, row.TxID, r.GasUsed, r.FrameFeePaid, result.fees)
			}
		})
	}
}
