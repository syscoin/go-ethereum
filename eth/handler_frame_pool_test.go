// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package eth

import (
	"bytes"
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
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/txpool/blobpool"
	"github.com/ethereum/go-ethereum/core/txpool/legacypool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/ethdb/pebble"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/params"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

// SYSCOIN: read the same offline Pali and initialized vault snapshots as
// core.TestNEVMFrameIntegration. Each node uses a shortened fork schedule,
// synthetic starting state and paired blocks supplied locally, outside ETH.
func TestNEVMFramePoolRelay(t *testing.T) {
	dir := os.Getenv("NEVM_FRAME_INTEGRATION_DIR")
	if dir == "" {
		dir = filepath.Join("..", "core", "testdata", "nevm-frames")
	}
	load := func(name string, dest any) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, dest); err != nil {
			t.Fatal(err)
		}
	}
	var proxy struct {
		Height                        int
		Implementation                common.Address
		ProxyCode, ImplementationCode hexutil.Bytes
		Storage                       map[common.Hash]common.Hash
	}
	load("proxy-fixture", &proxy)
	// Use the fixture's scheduled cutover. A deposit before that block must
	// revert even if the enclosing Frame is otherwise valid.
	if proxy.Height < 2 || proxy.Height > 128 {
		t.Fatal("unexpected synthetic vault cutover")
	}
	parents := proxy.Height - 1
	for _, profile := range []struct {
		config  *params.ChainConfig
		genesis common.Hash
	}{
		{params.SyscoinChainConfig, params.SyscoinGenesisHash},
		{params.TanenbaumChainConfig, params.TanenbaumGenesisHash},
	} {
		cfg := *profile.config
		cfg.LondonBlock, cfg.ShanghaiBlock, cfg.RolluxBlock = common.Big0, common.Big0, common.Big0
		cfg.NexusBlock, cfg.LibertyBlock, cfg.VaultMigrationBlock = common.Big0, common.Big0, common.Big1
		cfg.NEVMFramesBlock = big.NewInt(int64(proxy.Height))
		var wallet struct {
			ChainID                                uint64
			GenesisHash, Commitment                common.Hash
			Sender, Factory, Implementation, Vault common.Address
			InitialBalance                         string
			FactoryCode, ImplementationCode        hexutil.Bytes
			Transactions                           []struct {
				Kind string
				Raw  hexutil.Bytes
				TxID common.Hash
			}
		}
		load("nevm-"+cfg.ChainID.String(), &wallet)
		balance, ok := new(big.Int).SetString(wallet.InitialBalance, 10)
		if !ok || wallet.ChainID != cfg.ChainID.Uint64() || wallet.GenesisHash != profile.genesis ||
			len(wallet.Transactions) != 3 || cfg.VaultManagerV2 != wallet.Vault || len(proxy.Storage) == 0 || wallet.Commitment == (common.Hash{}) {
			t.Fatal("signed Pali or vault profile mismatch")
		}
		genesis := &core.Genesis{
			Config: &cfg, GasLimit: 30_000_000, BaseFee: big.NewInt(params.InitialBaseFee),
			Timestamp: 1_700_000_000, Difficulty: big.NewInt(1),
			Alloc: types.GenesisAlloc{
				wallet.Sender:         {Balance: balance},
				wallet.Factory:        {Code: wallet.FactoryCode, Nonce: 1},
				wallet.Implementation: {Code: wallet.ImplementationCode, Nonce: 1},
				wallet.Vault:          {Code: proxy.ProxyCode, Nonce: 1, Storage: proxy.Storage},
				proxy.Implementation:  {Code: proxy.ImplementationCode, Nonce: 1},
			},
		}
		txs := make(types.Transactions, len(wallet.Transactions))
		for i, row := range wallet.Transactions {
			tx := new(types.Transaction)
			if err := tx.UnmarshalBinary(row.Raw); err != nil {
				t.Fatal(err)
			}
			if row.Kind != []string{"birth", "payment", "deposit"}[i] || tx.Hash() != row.TxID ||
				tx.Type() != types.FrameTxType || tx.FrameTx().Sender != wallet.Sender || tx.ChainId().Cmp(cfg.ChainID) != 0 ||
				tx.Size() != uint64(len(row.Raw)) || (len(row.Raw) > txMaxBroadcastSize) != (i > 0) {
				t.Fatalf("wrong %s Frame fixture", row.Kind)
			}
			txs[i] = tx
		}
		engine := beacon.New(ethash.NewFaker())
		db, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, parents+len(txs), func(i int, b *core.BlockGen) {
			b.SetPoS()
			if i >= parents {
				b.AddTx(txs[i-parents])
			}
		})
		// Keep the signed deposit unchanged but replace its original block
		// with an empty one. The next block includes it at a different height.
		deposit := txs[len(txs)-1]
		parent := blocks[len(blocks)-2]
		replacement, _ := core.GenerateChain(&cfg, parent, engine, db, 2, func(i int, b *core.BlockGen) {
			b.SetPoS()
			if i == 1 {
				b.AddTx(deposit)
			}
		})
		db.Close()
		engine.Close()
		for _, version := range eth.ProtocolVersions {
			t.Run(fmt.Sprintf("%d/eth%d", wallet.ChainID, version), func(t *testing.T) {
				src, dst := newFramePoolPeer(t, genesis, 1), newFramePoolPeer(t, genesis, 2)
				relay := connectFramePeers(t, version, src, dst)
				for _, h := range []*handler{src, dst} {
					for _, b := range blocks[:parents-1] {
						insertFramePoolBlock(t, h, b)
					}
					checkFramePoolPreactivation(t, h, txs[0])
					insertFramePoolBlock(t, h, blocks[parents-1])
				}
				for i, tx := range txs {
					row := wallet.Transactions[i]
					relay(tx, row.Raw)
					for _, h := range []*handler{src, dst} {
						checkFramePoolPending(t, h, blocks[parents+i-1], tx, row.Raw)
						block := blocks[parents+i]
						insertFramePoolBlock(t, h, block)
						receipt := checkFramePoolInclusion(t, h, block, tx)
						if row.Kind == "deposit" {
							checkFramePoolDeposit(t, receipt, wallet.Vault, wallet.Sender, wallet.Commitment)
						}
					}
					t.Logf("%s %d bytes %s", row.Kind, len(row.Raw), tx.Hash())
				}
				// The rewind retains the old body for replay, but must drop its
				// canonical lookup and restore the pending deposit without Add.
				old := blocks[len(blocks)-1]
				raw := wallet.Transactions[len(txs)-1].Raw
				for _, h := range []*handler{src, dst} {
					rewindFramePool(t, h, parent.NumberU64())
					if h.chain.GetCanonicalHash(old.NumberU64()) != (common.Hash{}) || len(h.chain.ReadSYSHash(old.NumberU64())) != 0 {
						t.Fatal("rewind retained the old canonical block or pairing")
					}
					checkFramePoolPending(t, h, parent, deposit, raw)
					insertFramePoolBlock(t, h, replacement[0])
					checkFramePoolPending(t, h, replacement[0], deposit, raw)
					insertFramePoolBlock(t, h, replacement[1])
					receipt := checkFramePoolInclusion(t, h, replacement[1], deposit)
					checkFramePoolDeposit(t, receipt, wallet.Vault, wallet.Sender, wallet.Commitment)
				}
				t.Logf("both pools re-admitted %s on rewind to %d, re-included %d/%s -> %d/%s",
					deposit.Hash(), parent.NumberU64(), old.NumberU64(), old.Hash(), replacement[1].NumberU64(), replacement[1].Hash())
				// Crossing below activation must drop every displaced Frame. A
				// fresh local submission can be admitted again at the boundary.
				for _, h := range []*handler{src, dst} {
					rewindFramePool(t, h, uint64(parents-1))
					for _, tx := range txs {
						if lookup, included := h.chain.GetCanonicalTransaction(tx.Hash()); lookup != nil || included != nil || h.txpool.Has(tx.Hash()) {
							t.Fatalf("displaced %s retained below activation", tx.Hash())
						}
					}
					checkFramePoolPreactivation(t, h, txs[0])
					insertFramePoolBlock(t, h, blocks[parents-1])
					if err := h.txpool.Add(txs[:1], true)[0]; err != nil {
						t.Fatalf("birth readmission: %v", err)
					}
					checkFramePoolPending(t, h, blocks[parents-1], txs[0], wallet.Transactions[0].Raw)
				}
				t.Logf("both pools rejected displaced birth at head %d and accepted it again at head %d", parents-1, parents)
			})
		}
	}
}

func newFramePoolPeer(t *testing.T, genesis *core.Genesis, id byte) *handler {
	t.Helper()
	// A paired Syscoin head requires the same durability barrier as a node.
	kv, err := pebble.New(t.TempDir(), 16, 16, "", false)
	if err != nil {
		t.Fatal(err)
	}
	db := rawdb.NewDatabase(kv)
	t.Cleanup(func() { db.Close() })
	engine := beacon.New(ethash.NewFaker())
	t.Cleanup(func() { engine.Close() })
	chain, err := core.NewBlockChain(db, genesis, engine, core.DefaultConfig().WithStateScheme(rawdb.HashScheme))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(chain.Stop)
	legacy := legacypool.New(legacypool.DefaultConfig, chain)
	config := blobpool.DefaultConfig
	config.Datadir = t.TempDir()
	blobs := blobpool.New(config, chain, legacy.HasPendingAuth)
	pool, err := txpool.New(legacypool.DefaultConfig.PriceLimit, chain, []txpool.SubPool{legacy, blobs})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	h, err := newHandler(&handlerConfig{
		Database: db, Chain: chain, TxPool: pool, BlobPool: blobs, Network: genesis.Config.ChainID.Uint64(), NodeID: enode.ID{id},
		Sync: ethconfig.FullSync, BloomCache: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.Start(2)
	t.Cleanup(h.Stop)
	h.enableSyncedFeatures()
	return h
}

// The two chains receive paired blocks locally, outside the peer pipe. The
// transaction pool must advance from birth nonce zero to two before payment.
func insertFramePoolBlock(t *testing.T, h *handler, b *types.Block) {
	t.Helper()
	block := types.NewBlockWithHeader(b.Header()).WithBody(*b.Body())
	// A same-height replacement must have its own synthetic Core pairing.
	block.NevmBlockConnect = &types.NEVMBlockConnect{
		Block: block, Sysblockhash: string(crypto.Keccak256(block.Hash().Bytes())),
		Diff: new(wire.NEVMAddressDiff),
	}
	if _, err := h.chain.InsertChain(types.Blocks{block}); err != nil {
		t.Fatal(err)
	}
	if h.chain.GetCanonicalHash(block.NumberU64()) != block.Hash() || string(h.chain.ReadSYSHash(block.NumberU64())) != block.NevmBlockConnect.Sysblockhash {
		t.Fatalf("wrong canonical block or Core pairing at %d", block.NumberU64())
	}
	if err := h.txpool.(*txpool.TxPool).Sync(); err != nil {
		t.Fatal(err)
	}
}

func checkFramePoolPreactivation(t *testing.T, h *handler, birth *types.Transaction) {
	t.Helper()
	err := h.txpool.Add(types.Transactions{birth}, true)[0]
	if !errors.Is(err, core.ErrTxTypeNotSupported) || h.txpool.Has(birth.Hash()) {
		t.Fatalf("preactivation birth admission: %v", err)
	}
}

func rewindFramePool(t *testing.T, h *handler, height uint64) {
	t.Helper()
	target := h.chain.GetCanonicalHash(height)
	if err := h.chain.SetHead(height); err != nil {
		t.Fatal(err)
	}
	if err := h.txpool.(*txpool.TxPool).Sync(); err != nil {
		t.Fatal(err)
	}
	if h.chain.CurrentBlock().Hash() != target {
		t.Fatalf("rewind missed %s", target)
	}
}

func checkFramePoolInclusion(t *testing.T, h *handler, block *types.Block, tx *types.Transaction) *types.Receipt {
	t.Helper()
	lookup, included := h.chain.GetCanonicalTransaction(tx.Hash())
	if h.txpool.Has(tx.Hash()) || lookup == nil || included == nil || included.Hash() != tx.Hash() ||
		lookup.BlockHash != block.Hash() || lookup.BlockIndex != block.NumberU64() || lookup.Index != 0 {
		t.Fatalf("%s missing or still pending at block %d", tx.Hash(), block.NumberU64())
	}
	receipts := h.chain.GetReceiptsByHash(lookup.BlockHash)
	if len(receipts) != 1 || receipts[0].BlockNumber == nil || receipts[0].TxHash != tx.Hash() || receipts[0].BlockHash != block.Hash() ||
		receipts[0].BlockNumber.Uint64() != block.NumberU64() || receipts[0].Status != types.ReceiptStatusSuccessful {
		t.Fatalf("wrong receipt for %s at block %d", tx.Hash(), block.NumberU64())
	}
	if err := receipts[0].ValidateFrameResults(tx); err != nil {
		t.Fatal(err)
	}
	return receipts[0]
}

func checkFramePoolPending(t *testing.T, h *handler, parent *types.Block, tx *types.Transaction, want []byte) {
	t.Helper()
	if lookup, included := h.chain.GetCanonicalTransaction(tx.Hash()); lookup != nil || included != nil {
		t.Fatalf("pending transaction %s still has a canonical lookup", tx.Hash())
	}
	pending, count := h.txpool.Pending(txpool.PendingFilter{})
	group := pending[tx.FrameTx().Sender]
	if count != 1 || len(group) != 1 || group[0].Hash != tx.Hash() || h.chain.CurrentBlock().Hash() != parent.Hash() {
		t.Fatalf("%s not pending at expected parent %s", tx.Hash(), parent.Hash())
	}
	got := group[0].Resolve()
	if got == nil {
		t.Fatalf("%s missing from pool", tx.Hash())
	}
	raw, err := got.MarshalBinary()
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatalf("%s pending bytes mismatch: %v", tx.Hash(), err)
	}
}

func checkFramePoolDeposit(t *testing.T, receipt *types.Receipt, vault, sender common.Address, commitment common.Hash) {
	t.Helper()
	// The signed fixture deposits one SYS. Bind the vault's final SENDER log
	// to the actual payer and P2MR output, beyond the transaction status.
	logs := receipt.FrameReceipts[len(receipt.FrameReceipts)-1].Logs
	topics := []common.Hash{crypto.Keccak256Hash([]byte("TokenFreezeP2MR(uint64,address,uint256,bytes32)")), common.BigToHash(big.NewInt(123456)), common.BytesToHash(sender[:])}
	data := append(common.BigToHash(big.NewInt(100_000_000)).Bytes(), commitment[:]...)
	if receipt.Payer == nil || *receipt.Payer != sender || len(logs) != 2 || logs[1].Address != vault ||
		!slices.Equal(logs[1].Topics, topics) || !bytes.Equal(logs[1].Data, data) {
		t.Fatal("unexpected deposit payer, vault, value or payment commitment")
	}
}
