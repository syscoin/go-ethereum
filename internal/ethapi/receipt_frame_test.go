// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Type-6 receipt lookup through hot and frozen storage.

package ethapi

import (
	"bytes"
	"context"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/ethereum/go-ethereum/trie"
)

// Exercise the real on-disk codecs and indexed lookup without mining a block.
type frameLookupBackend struct{ testBackend }

func (b *frameLookupBackend) ChainConfig() *params.ChainConfig { return params.TestChainConfig }
func (b *frameLookupBackend) HeaderByHash(_ context.Context, h common.Hash) (*types.Header, error) {
	return rawdb.ReadHeader(b.db, h, 1), nil
}
func (b *frameLookupBackend) BlockByNumberOrHash(_ context.Context, id rpc.BlockNumberOrHash) (*types.Block, error) {
	hash, _ := id.Hash()
	return rawdb.ReadBlock(b.db, hash, 1), nil
}
func (b *frameLookupBackend) GetReceipts(_ context.Context, h common.Hash) (types.Receipts, error) {
	return rawdb.ReadReceipts(b.db, h, 1, 0, b.ChainConfig()), nil
}

func TestFrameReceiptLookup(t *testing.T) {
	fixture, err := os.ReadFile("../../core/types/testdata/frame_tx.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name           string
		RawTransaction hexutil.Bytes
		TxHash         common.Hash
	}
	if err := json.Unmarshal(fixture, &vectors); err != nil {
		t.Fatal(err)
	}
	var tx types.Transaction
	v := vectors[0]
	if err := tx.UnmarshalBinary(v.RawTransaction); err != nil {
		t.Fatal(err)
	}
	if v.Name != "no-proofs" || tx.Hash() != v.TxHash || crypto.Keccak256Hash(v.RawTransaction) == v.TxHash {
		t.Fatal("expected the Pali frame transaction ID")
	}
	sender, vault := tx.FrameTx().Sender, *tx.FrameTx().Frames[1].Target
	topic := crypto.Keccak256Hash([]byte("TokenFreezeP2MR(uint64,address,uint256,bytes32)"))
	event := &types.Log{Address: vault, Topics: []common.Hash{topic, common.BigToHash(big.NewInt(9999)), common.BytesToHash(sender[:])}, Data: make([]byte, 64)}
	event.Data[31], event.Data[63] = 1, 2
	// Use independent payer, sender and emitter identities. The synthetic
	// event tests the receipt codec only, not execution of the fixture data.
	payer := common.Address{8}
	receipt := &types.Receipt{CumulativeGasUsed: 93082}
	if err := receipt.SetFrameResults(payer, []types.FrameReceipt{
		{Status: 1, GasUsed: types.FrameGasUsed{Execution: 10000}},
		{Status: 1, GasUsed: types.FrameGasUsed{Execution: 19000}, Logs: []*types.Log{event}},
	}); err != nil {
		t.Fatal(err)
	}
	legacy := types.NewTx(&types.LegacyTx{To: &vault, Gas: 21000, GasPrice: big.NewInt(20)})
	prior := &types.Receipt{Status: 1, CumulativeGasUsed: 21000, Logs: []*types.Log{{Address: common.Address{5}}}}
	prior.Bloom = types.CreateBloom(prior)
	// The trailing transaction exercises the indexed reader's fast path
	// which skips the Frame payload when deriving gas and log offsets.
	trailing := types.NewTx(&types.LegacyTx{Nonce: 1, To: &vault, Gas: 21000, GasPrice: big.NewInt(20)})
	after := &types.Receipt{Status: 1, CumulativeGasUsed: receipt.CumulativeGasUsed + 21000, Logs: []*types.Log{{Address: common.Address{6}}}}
	after.Bloom = types.CreateBloom(after)
	rs := types.Receipts{prior, receipt, after}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	chain, err := core.NewBlockChain(db, &core.Genesis{Config: params.TestChainConfig}, ethash.NewFaker(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	genesis := chain.Genesis()
	block := types.NewBlock(&types.Header{ParentHash: genesis.Hash(), Number: big.NewInt(1), Difficulty: big.NewInt(1), BaseFee: big.NewInt(20), GasLimit: 30000000, GasUsed: after.CumulativeGasUsed},
		&types.Body{Transactions: []*types.Transaction{legacy, &tx, trailing}}, rs, trie.NewStackTrie(nil))
	t.Run("archive reopen", func(t *testing.T) {
		dir := t.TempDir()
		write, err := rawdb.NewDatabaseWithFreezer(rawdb.NewMemoryDatabase(), dir, "", false)
		if err != nil {
			t.Fatal(err)
		}
		_, err = rawdb.WriteAncientBlocks(write, []*types.Block{genesis, block}, types.EncodeBlockReceiptLists([]types.Receipts{nil, rs}))
		if closeErr := write.Close(); closeErr != nil || err != nil {
			t.Fatalf("writing freezer: %v, closing: %v", err, closeErr)
		}
		read, err := rawdb.NewDatabaseWithFreezer(rawdb.NewMemoryDatabase(), dir, "", true)
		if err != nil {
			t.Fatal(err)
		}
		defer read.Close()
		// The archive reopens with a fresh, writable in-memory index.
		rawdb.WriteTxLookupEntriesByBlock(read, block)
		gotTx, gotBlock, gotHeight, gotIndex := rawdb.ReadCanonicalTransaction(read, v.TxHash)
		if gotTx == nil || gotTx.Hash() != v.TxHash || gotBlock != block.Hash() || gotHeight != 1 || gotIndex != 1 {
			t.Fatalf("wrong archive Frame transaction %v at %v/%d/%d", gotTx, gotBlock, gotHeight, gotIndex)
		}
		_, offsets, err := rawdb.ReadCanonicalRawReceipt(read, block.Hash(), 1, 2)
		if err != nil || offsets.GasUsed != 21000 || offsets.LogIndex != 2 {
			t.Fatalf("wrong archive offset after Frame: %+v, %v", offsets, err)
		}
		got := rawdb.ReadReceipts(read, block.Hash(), 1, 0, params.TestChainConfig)
		if len(got) != len(rs) || types.DeriveSha(got, trie.NewStackTrie(nil)) != block.ReceiptHash() || got[1].TxHash != v.TxHash || len(got[1].FrameReceipts) != 2 || len(got[1].FrameReceipts[1].Logs) != 1 || got[1].FrameReceipts[1].Logs[0].Index != 1 {
			t.Fatalf("lost receipt metadata on archive reopen: %+v", got)
		}
	})
	h := block.Hash()
	rawdb.WriteBlock(db, block)
	rawdb.WriteCanonicalHash(db, h, 1)
	rawdb.WriteReceipts(db, h, 1, rs)
	rawdb.WriteTxLookupEntriesByBlock(db, block)
	alias := crypto.Keccak256Hash(v.RawTransaction)
	rawdb.WriteTxLookupEntries(db, 1, []common.Hash{alias})
	if gotTx, _, _, _ := rawdb.ReadCanonicalTransaction(db, alias); gotTx != nil {
		t.Fatal("Frame raw hash treated as a transaction ID")
	}
	stored, err := rawdb.ReadRawReceiptsFromKVWithError(db, h, 1)
	if err == nil {
		err = stored.DeriveFields(params.TestChainConfig, h, 1, 0, block.BaseFee(), nil, block.Transactions())
	}
	if err != nil || len(stored) != len(rs) || types.DeriveSha(stored, trie.NewStackTrie(nil)) != block.ReceiptHash() {
		t.Fatalf("inconsistent receipt root after storage: %v", err)
	}
	logs := rawdb.ReadLogs(db, h, 1)
	if len(logs) != len(rs) || len(logs[0]) != 1 || len(logs[1]) != 1 || logs[1][0].Topics[0] != topic {
		t.Fatal("log-only reader lost the event")
	}
	ctx := context.Background()
	b := &frameLookupBackend{testBackend{db: db, chain: chain}}
	api := NewTransactionAPI(b, new(AddrLocker))
	id := rpc.BlockNumberOrHashWithHash(h, true)
	lookup, err := api.GetTransactionByHash(ctx, v.TxHash)
	if err != nil || lookup == nil || lookup.From != sender || lookup.Sender == nil || *lookup.Sender != sender || lookup.Hash != v.TxHash || lookup.FrameProfile != "eip8141" || len(lookup.Frames) != 2 || !bytes.Equal(lookup.Raw, v.RawTransaction) {
		t.Fatalf("wrong indexed transaction %#v: %v", lookup, err)
	}
	payload, err := json.Marshal(lookup)
	if err != nil {
		t.Fatal(err)
	}
	var decoded types.Transaction
	if err := json.Unmarshal(payload, &decoded); err != nil || decoded.Hash() != v.TxHash {
		t.Fatalf("transaction RPC round trip: %s, %v", payload, err)
	}
	raw, err := api.GetRawTransactionByHash(ctx, v.TxHash)
	if err != nil || !bytes.Equal(raw, v.RawTransaction) {
		t.Fatalf("raw transaction %x: %v", raw, err)
	}
	rawReceipts, err := NewDebugAPI(b).GetRawReceipts(ctx, id)
	want, encodeErr := receipt.MarshalBinary()
	if err != nil || encodeErr != nil || len(rawReceipts) != len(rs) || !bytes.Equal(rawReceipts[1], want) {
		t.Fatalf("raw receipt mismatch: %v, %v", err, encodeErr)
	}
	blockReceipts, err := NewBlockChainAPI(b).GetBlockReceipts(ctx, id)
	if err != nil || len(blockReceipts) != len(rs) || blockReceipts[0]["frameReceipts"] != nil {
		t.Fatalf("block receipt lookup: %v", err)
	}
	trailingFields, err := api.GetTransactionReceipt(ctx, trailing.Hash())
	if err != nil || trailingFields["gasUsed"] != hexutil.Uint64(21000) || trailingFields["frameReceipts"] != nil {
		t.Fatalf("legacy receipt after Frame: %v, %v", trailingFields, err)
	}
	if got := trailingFields["logs"].([]*types.Log); len(got) != 1 || got[0].Index != 2 || got[0].TxHash != trailing.Hash() {
		t.Fatalf("legacy log offsets after Frame: %v", got)
	}
	single, err := api.GetTransactionReceipt(ctx, v.TxHash)
	if err != nil || single == nil {
		t.Fatalf("receipt lookup: %v", err)
	}
	for _, fields := range []map[string]interface{}{single, blockReceipts[1]} {
		if fields["from"] != sender || fields["contractAddress"] != nil || fields["frameFeeAsset"].(map[string]string)["kind"] != "nativeSys" {
			t.Fatal("incorrect receipt identities or fee asset")
		}
		data, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		var out types.Receipt
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("receipt RPC round trip: %s, %v", data, err)
		}
		if out.TxHash != v.TxHash || out.BlockHash != h || out.TransactionIndex != 1 || out.Payer == nil || *out.Payer != payer || out.GasUsed != 72082 || out.FrameFeePaid == nil || out.FrameFeePaid.Cmp(big.NewInt(72082*1000000020)) != 0 || out.Status != 1 || out.Type != types.FrameTxType {
			t.Fatalf("receipt fields %s", data)
		}
		if len(out.FrameReceipts) != 2 || len(out.FrameReceipts[0].Logs) != 0 || len(out.FrameReceipts[1].Logs) != 1 || len(out.Logs) != 1 || out.FrameReceipts[1].Logs[0] != out.Logs[0] {
			t.Fatal("lost unique frame binding")
		}
		l := out.Logs[0]
		if l.TxHash != v.TxHash || l.Index != 1 || l.TxIndex != 1 || l.BlockHash != h || l.BlockNumber != 1 || l.Address != vault || l.Topics[0] != topic {
			t.Fatalf("derived log: %+v", l)
		}
	}
}
