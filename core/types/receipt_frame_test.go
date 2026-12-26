// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: NEVM typed receipts and journal projection controls.

package types

import (
	"bytes"
	"encoding/json"
	"math/big"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
)

// Independent EELS Bogota 4e1f4b2e vectors from zkSYS lib/types/src/receipt/frame.rs.
func TestFrameReceiptVectors(t *testing.T) {
	for _, tc := range []struct {
		name, raw          string
		cumulative, status uint64
		count              int
	}{
		{"installed", "06f84983104cce9482b6b71ec3c93c4b2d2ae4ff6e99c5fbf920b724efc801c58307a12080c0ca01c782a739830409f2c0c701c482100780c0c701c482059880c0ca01c7826f458302fd00c0", 1068238, 1, 5},
		{"reverted", "06f83b831a26ab9482b6b71ec3c93c4b2d2ae4ff6e99c5fbf920b724e1c801c58307a12080c0c701c4822afb80c0c701c48253b880c0c780c4820bbe80c0", 1713835, 0, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := common.FromHex(tc.raw)
			var r Receipt
			if err := r.UnmarshalBinary(raw); err != nil {
				t.Fatal(err)
			}
			if r.Status != tc.status || len(r.FrameReceipts) != tc.count || r.CumulativeGasUsed != tc.cumulative || *r.Payer != common.HexToAddress("82b6b71ec3c93c4b2d2ae4ff6e99c5fbf920b724") || r.FrameReceipts[0].GasUsed.Execution != 500000 {
				t.Fatalf("unexpected receipt: %+v", r)
			}
			checkFrameWire(t, &r, raw)
		})
	}
}

func checkFrameWire(t *testing.T, r *Receipt, raw []byte) {
	t.Helper()
	var trie bytes.Buffer
	Receipts{r}.EncodeIndex(0, &trie)
	if !bytes.Equal(trie.Bytes(), raw) {
		t.Fatalf("trie: %x, want %x", trie.Bytes(), raw)
	}
	for _, name := range []string{"network", "storage", "era", "json"} {
		var out Receipt
		switch name {
		case "network":
			pkt, err := rlp.EncodeToBytes(r)
			if err != nil {
				t.Fatal(err)
			}
			want, err := rlp.EncodeToBytes(raw)
			if err != nil || !bytes.Equal(pkt, want) {
				t.Fatalf("packet %x, want %x: %v", pkt, want, err)
			}
			if err := rlp.DecodeBytes(pkt, &out); err != nil {
				t.Fatal(err)
			}
		case "storage":
			data, err := rlp.EncodeToBytes((*ReceiptForStorage)(r))
			if err != nil {
				t.Fatal(err)
			}
			if err := rlp.DecodeBytes(data, (*ReceiptForStorage)(&out)); err != nil {
				t.Fatal(err)
			}
		case "era":
			data, err := rlp.EncodeToBytes((*SlimReceipt)(r))
			if err != nil {
				t.Fatal(err)
			}
			if err := rlp.DecodeBytes(data, (*SlimReceipt)(&out)); err != nil {
				t.Fatal(err)
			}
		case "json":
			data, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(data, &out); err != nil {
				t.Fatalf("%s: %v", data, err)
			}
		}
		got, err := out.MarshalBinary()
		if err != nil || !bytes.Equal(got, raw) || out.Bloom != r.Bloom || out.Status != r.Status {
			t.Fatalf("%s: got %x want %x: %v", name, got, raw, err)
		}
		pos := 0
		for _, f := range out.FrameReceipts {
			for _, l := range f.Logs {
				if l != out.Logs[pos] {
					t.Fatal("detached frame log")
				}
				pos++
			}
		}
	}
}

func TestFrameReceiptProjection(t *testing.T) {
	sender, vault := common.Address{1}, common.Address{2}
	tx := NewTx(&FrameTx{ChainID: big.NewInt(57), Sender: sender, MaxFee: big.NewInt(5000001), Tip: big.NewInt(100), Frames: []Frame{
		{Mode: FrameModeVerify, Flags: FrameApproveExecution | FrameApprovePayment, ExecutionGas: 50000},
		{Mode: FrameModeSender, Target: &vault, ExecutionGas: 80000, StateGas: 10000},
		{Mode: FrameModeSender, Target: &vault, ExecutionGas: 50000},
	}})
	r := &Receipt{CumulativeGasUsed: 90000}
	frames := []FrameReceipt{
		{Status: 1, GasUsed: FrameGasUsed{10000, 0}},
		{Status: 1, GasUsed: FrameGasUsed{21000, 5800}, Logs: []*Log{{Address: vault, Topics: []common.Hash{{4}}, Data: []byte{1, 2, 3}}}},
		{Status: 0, GasUsed: FrameGasUsed{5000, 0}},
	}
	if err := r.SetFrameResults(sender, frames); err != nil {
		t.Fatal(err)
	}
	if r.Status != 0 || len(r.Logs) != 1 || !r.Bloom.Test(vault[:]) {
		t.Fatal("failed outer lost a surviving log")
	}
	raw, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	checkFrameWire(t, r, raw)
	head := common.Hash{8}
	rs := Receipts{&Receipt{CumulativeGasUsed: 21000, Logs: []*Log{{}}}, r}
	if err := rs.DeriveFields(params.TestChainConfig, head, 7, 42, big.NewInt(20), nil, []*Transaction{NewTx(&LegacyTx{To: &vault}), tx}); err != nil {
		t.Fatal(err)
	}
	// SYSCOIN: GASPRICE uses the full gas limit, even when unused gas
	// lets the final charge per unit exceed that price.
	wantPrice := new(big.Int).Quo(big.NewInt(5000001), new(big.Int).SetUint64(tx.Gas()))
	if wantPrice.Uint64() >= 72 || r.FrameFeePaid.Cmp(big.NewInt(5000001)) != 0 || r.EffectiveGasPrice.Cmp(wantPrice) != 0 {
		t.Fatalf("paid=%v price=%v, want 5000001 and %v", r.FrameFeePaid, r.EffectiveGasPrice, wantPrice)
	}
	l := r.FrameReceipts[1].Logs[0]
	if r.ContractAddress != (common.Address{}) || r.GasUsed != 69000 || l != r.Logs[0] || l.Index != 1 || l.TxIndex != 1 || l.TxHash != tx.Hash() || l.BlockNumber != 7 || l.BlockHash != head || l.BlockTimestamp != 42 {
		t.Fatal("incorrect derived fields")
	}
	checkFrameWire(t, r, raw)
	// SYSCOIN: indexed transaction lookup derives just one receipt.
	// It must agree with the full block, including the paid remainder.
	db := EncodeBlockReceiptLists([]Receipts{rs})
	var stored []*ReceiptForStorage
	if err := rlp.DecodeBytes(db[0], &stored); err != nil {
		t.Fatal(err)
	}
	single := (*Receipt)(stored[1])
	ctx := DeriveReceiptContext{BlockHash: head, BlockNumber: 7, BlockTime: 42, BaseFee: big.NewInt(20), GasUsed: 69000, LogIndex: 1, Tx: tx, TxIndex: 1}
	signer := LatestSignerForChainID(tx.ChainId())
	if err := single.DeriveFields(signer, ctx); err != nil {
		t.Fatal(err)
	}
	if single.FrameFeePaid.Cmp(r.FrameFeePaid) != 0 || single.EffectiveGasPrice.Cmp(r.EffectiveGasPrice) != 0 ||
		single.ContractAddress != (common.Address{}) || *single.Payer != sender ||
		!sameFrameLog(single.FrameReceipts[1].Logs[0], l) || single.FrameReceipts[1].Logs[0] != single.Logs[0] {
		t.Fatal("indexed receipt disagrees with full Frame derivation")
	}
	// SYSCOIN: without a tip, the execution price and charge stay proportional.
	noTip := tx.FrameTx()
	noTip.Tip = new(big.Int)
	ctx.Tx = NewTx(noTip)
	if err := single.DeriveFields(signer, ctx); err != nil {
		t.Fatal(err)
	}
	if single.EffectiveGasPrice.Cmp(ctx.BaseFee) != 0 || single.FrameFeePaid.Cmp(big.NewInt(69000*20)) != 0 {
		t.Fatalf("zero-tip receipt paid=%v price=%v", single.FrameFeePaid, single.EffectiveGasPrice)
	}
	ctx.GasUsed = 0
	if err := single.DeriveFields(signer, ctx); err == nil {
		t.Fatal("accepted zero paid Frame gas")
	}
	ctx.GasUsed = 69000
	ctx.Tx = NewTx(&LegacyTx{To: &vault})
	if err := single.DeriveFields(signer, ctx); err == nil {
		t.Fatal("accepted Frame journal for legacy transaction")
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	broken := bytes.Replace(encoded, []byte(`"logIndex":"0x1"`), []byte(`"logIndex":"0x2"`), 1)
	if err := json.Unmarshal(broken, new(Receipt)); err == nil {
		t.Fatal("accepted different frame log index")
	}
	r.Logs = nil
	if _, err := r.MarshalBinary(); err == nil {
		t.Fatal("missing flat log")
	}
	if _, err := rlp.EncodeToBytes((*ReceiptForStorage)(r)); err == nil {
		t.Fatal("stored a detached frame log")
	}
}

func TestFrameReceiptRejectInvalid(t *testing.T) {
	bad := []frameOutcomes{
		nil, make(frameOutcomes, 65),
		{{Status: 3}},
		{{Status: 0, GasUsed: FrameGasUsed{0, 1}}},
		{{Status: 2, GasUsed: FrameGasUsed{1, 0}}},
		{{Status: 0, Logs: []*Log{{}}}},
		{{Status: 1, Logs: []*Log{{Topics: make([]common.Hash, 5)}}}},
	}
	for i, frames := range bad {
		data, err := rlp.EncodeToBytes(frameReceiptRLP{12, common.Address{}, frames})
		if err != nil {
			t.Fatal(err)
		}
		if err := new(Receipt).UnmarshalBinary(append([]byte{6}, data...)); err == nil {
			t.Fatalf("accepted malformed receipt %d", i)
		}
	}
	for _, input := range []string{"06c0", "06de80940000000000000000000000000000000000000000c6c500c28080c0", "06de80940000000000000000000000000000000000000000c6c501c28080c000"} {
		if err := new(Receipt).UnmarshalBinary(common.FromHex(input)); err == nil {
			t.Fatalf("accepted %s", input)
		}
	}
	for i, tc := range []struct {
		logs []*Log
		out  storedFrameResult
	}{
		{nil, storedFrameResult{Status: 1, LogCount: 1}},
		{[]*Log{{}}, storedFrameResult{Status: 1}},
		{[]*Log{{}}, storedFrameResult{Status: 0, LogCount: 1}},
	} {
		data, err := rlp.EncodeToBytes(storedFrameReceipt{Results: []storedFrameResult{tc.out}})
		if err != nil {
			t.Fatal(err)
		}
		b, err := rlp.EncodeToBytes(storedReceiptRLP{append(slices.Clone(storedFramePrefix), data...), 1, tc.logs})
		if err != nil {
			t.Fatal(err)
		}
		if err := rlp.DecodeBytes(b, new(ReceiptForStorage)); err == nil {
			t.Fatalf("accepted invalid storage summary %d", i)
		}
	}
}

func TestFrameReceiptAtomicResults(t *testing.T) {
	sender := common.Address{1}
	tx := NewTx(&FrameTx{Sender: sender, Frames: []Frame{
		{Mode: FrameModeVerify, ExecutionGas: 100},
		{Mode: FrameModeSender, ExecutionGas: 100, StateGas: 100, Flags: FrameAtomicBatch},
		{Mode: FrameModeSender, ExecutionGas: 100, Flags: FrameAtomicBatch},
		{Mode: FrameModeSender, ExecutionGas: 100},
		{Mode: FrameModeSender, ExecutionGas: 100},
	}})
	for _, tc := range []struct {
		name        string
		bad         int
		replacement FrameReceipt
	}{
		{"valid", -1, FrameReceipt{}},
		{"verify failed", 0, FrameReceipt{Status: 0}},
		{"excess gas", 1, FrameReceipt{Status: 1, GasUsed: FrameGasUsed{101, 0}}},
		{"rolled back state", 1, FrameReceipt{Status: 1, GasUsed: FrameGasUsed{1, 1}}},
		{"rolled back logs", 1, FrameReceipt{Status: 1, Logs: []*Log{{}}}},
		{"missing skip", 3, FrameReceipt{Status: 1}},
		{"skip next group", 4, FrameReceipt{Status: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frames := []FrameReceipt{{Status: 1}, {Status: 1}, {Status: 0}, {Status: 2}, {Status: 1, Logs: []*Log{{}}}}
			if tc.bad >= 0 {
				frames[tc.bad] = tc.replacement
			}
			r := new(Receipt)
			if err := r.SetFrameResults(sender, frames); err != nil {
				t.Fatal(err)
			}
			if err := r.ValidateFrameResults(tx); (err == nil) != (tc.bad < 0) {
				t.Fatalf("unexpected validation result %v", err)
			}
		})
	}
}

func TestFrameReceiptStorageMarker(t *testing.T) {
	r := new(Receipt)
	if err := r.SetFrameResults(common.Address{}, []FrameReceipt{{Status: 1}}); err != nil {
		t.Fatal(err)
	}
	stored, err := r.frameStorage()
	if err != nil || len(stored) != common.HashLength+1 {
		t.Fatalf("minimum frame header %x, err %v", stored, err)
	}
	raw, err := r.MarshalBinary()
	if err != nil || len(raw) != 31 {
		t.Fatalf("minimum frame encoding %x, err %v", raw, err)
	}
	checkFrameWire(t, r, raw)
	// A legacy root can have any prefix, including a valid frame marker.
	root := stored[:common.HashLength]
	data, err := rlp.EncodeToBytes(&ReceiptForStorage{PostState: root})
	if err != nil {
		t.Fatal(err)
	}
	decoded := ReceiptForStorage(*r)
	if err := rlp.DecodeBytes(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.PostState, root) || decoded.Payer != nil || decoded.FrameReceipts != nil || decoded.Type != LegacyTxType {
		t.Fatal("legacy receipt confused with frame header")
	}
}

func TestFrameReceiptLogPositions(t *testing.T) {
	l := &Log{Address: common.Address{1}}
	frames := []FrameReceipt{
		{Status: 1, Logs: []*Log{l}},
		{Status: 1, Logs: []*Log{l}},
	}
	r := new(Receipt)
	if err := r.SetFrameResults(common.Address{}, frames); err == nil {
		t.Fatal("one log object cannot hold two independent indices")
	}
	distinct := *l
	frames[1].Logs[0] = &distinct
	if err := r.SetFrameResults(common.Address{}, frames); err != nil {
		t.Fatal(err)
	}
	r.Logs[1].Index = 1
	raw, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	checkFrameWire(t, r, raw)
	copyOfFirst := *l
	r.Logs[0] = &copyOfFirst
	if _, err := r.MarshalBinary(); err == nil {
		t.Fatal("accepted a detached flat log")
	}
}

func TestFrameReceiptJSONChecks(t *testing.T) {
	r := new(Receipt)
	if err := r.SetFrameResults(common.Address{}, []FrameReceipt{{Status: 0}}); err != nil {
		t.Fatal(err)
	}
	valid, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ from, to string }{
		{`"type":"0x6"`, `"type":"0x106"`},
		{`"type":"0x6"`, `"type":"0x2"`},
		{`"status":"0x0",`, ``},
		{`"status":"0x0"`, `"status":"0x1"`},
		{`"logsBloom":"0x0`, `"logsBloom":"0x1`},
		{`"logs":[]`, `"logs":null`},
	} {
		broken := bytes.Replace(valid, []byte(tc.from), []byte(tc.to), 1)
		if bytes.Equal(valid, broken) || json.Unmarshal(broken, new(Receipt)) == nil {
			t.Fatalf("invalid receipt accepted after replacing %s by %s", tc.from, tc.to)
		}
	}
}

func TestFrameReceiptProofAndPairing(t *testing.T) {
	tx := NewTx(&FrameTx{Frames: []Frame{{Mode: FrameModeProof, ExecutionGas: 100}}})
	for i, tc := range []FrameReceipt{
		{Status: 1, GasUsed: FrameGasUsed{Execution: 100}},
		{Status: 1, GasUsed: FrameGasUsed{Execution: 99}},
		{Status: 1, GasUsed: FrameGasUsed{Execution: 100}, Logs: []*Log{{}}},
		{Status: 0, GasUsed: FrameGasUsed{Execution: 100}},
	} {
		r := new(Receipt)
		if err := r.SetFrameResults(common.Address{}, []FrameReceipt{tc}); err != nil {
			t.Fatal(err)
		}
		if err := r.ValidateFrameResults(tx); (err == nil) != (i == 0) {
			t.Fatalf("unexpected proof outcome %d: %v", i, err)
		}
	}
	legacy := NewTx(&LegacyTx{})
	frame := new(Receipt)
	if err := frame.SetFrameResults(common.Address{}, []FrameReceipt{{Status: 1}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		tx      *Transaction
		receipt *Receipt
	}{{legacy, frame}, {tx, &Receipt{}}} {
		rs := Receipts{tc.receipt}
		if err := rs.DeriveFields(params.TestChainConfig, common.Hash{}, 1, 0, big.NewInt(1), nil, []*Transaction{tc.tx}); err == nil {
			t.Fatal("transaction and receipt types disagree")
		}
	}
}
