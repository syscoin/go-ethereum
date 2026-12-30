// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

package types

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

// SYSCOIN: Pali 715f2a7b eip8141-transaction-hash-vectors.json, plus four independent
// synthetic Guardian sends. For the three mixed vectors Pali re-encoded the
// transactions and computed both digests with blobVersionedHashes cleared.
func TestFrameTxPaliWire(t *testing.T) {
	data, err := os.ReadFile("testdata/frame_tx.json")
	if err != nil {
		t.Fatal(err)
	}
	var tests []struct {
		Name            string
		RawTransaction  hexutil.Bytes
		SigHash, TxHash common.Hash
		MaxGas          uint64 `json:"maxGas,string"`
		Reservation     uint64 `json:"reservation,string"`
	}
	if err = json.Unmarshal(data, &tests); err != nil {
		t.Fatal(err)
	}
	if len(tests) != 9 {
		t.Fatalf("got %d vectors", len(tests))
	}
	for _, v := range tests {
		t.Run(v.Name, func(t *testing.T) {
			var tx Transaction
			if err := tx.UnmarshalBinary(v.RawTransaction); err != nil {
				t.Fatal(err)
			}
			if tx.Type() != FrameTxType || tx.FrameSigningHash() != v.SigHash || tx.Hash() != v.TxHash {
				t.Fatalf("type %x signature %x tx hash %x", tx.Type(), tx.FrameSigningHash(), tx.Hash())
			}
			if tx.Hash() == crypto.Keccak256Hash(v.RawTransaction) {
				t.Fatal("unexpected ordinary raw-bytes hash")
			}
			if tx.Gas() != v.MaxGas || tx.Size() != uint64(len(v.RawTransaction)) {
				t.Fatalf("gas %d size %d", tx.Gas(), tx.Size())
			}
			frame := tx.FrameTx()
			signer := LatestSignerForChainID(frame.ChainID)
			if sender, err := Sender(signer, &tx); err != nil || sender != frame.Sender || signer.Hash(&tx) != v.SigHash {
				t.Fatalf("sender %x, err %v", sender, err)
			}
			if v.Reservation != 0 {
				reserve, price, err := frame.FeeBudget(big.NewInt(1000))
				if err != nil || reserve.Cmp(new(big.Int).SetUint64(v.Reservation)) != 0 || price.Cmp(big.NewInt(1000)) != 0 {
					t.Fatalf("reserve %v price %v err %v", reserve, price, err)
				}
			}
			check := func(tx *Transaction) {
				t.Helper()
				raw, err := tx.MarshalBinary()
				if err != nil || !bytes.Equal(raw, v.RawTransaction) || tx.Hash() != v.TxHash || tx.Size() != uint64(len(raw)) || tx.Gas() != v.MaxGas {
					t.Fatalf("roundtrip hash=%x size=%d gas=%d err=%v", tx.Hash(), tx.Size(), tx.Gas(), err)
				}
			}
			check(NewTx(frame))
			var buf bytes.Buffer
			Transactions{&tx}.EncodeIndex(0, &buf)
			if !bytes.Equal(buf.Bytes(), v.RawTransaction) {
				t.Fatal("wrong transaction trie input")
			}
			outer, err := rlp.EncodeToBytes(&tx)
			if err != nil {
				t.Fatal(err)
			}
			want, err := rlp.EncodeToBytes([]byte(v.RawTransaction))
			if err != nil || !bytes.Equal(outer, want) {
				t.Fatal("wrong block RLP string")
			}
			var decoded Transaction
			if err = rlp.DecodeBytes(outer, &decoded); err != nil {
				t.Fatal(err)
			}
			check(&decoded)
			wireJSON, err := json.Marshal(&tx)
			if err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal(wireJSON, &decoded); err != nil {
				t.Fatal(err)
			}
			check(&decoded)
			var inner FrameTx
			if err = json.Unmarshal(wireJSON, &inner); err != nil {
				t.Fatal(err)
			}
			check(NewTx(&inner))
			innerJSON, err := json.Marshal(inner)
			if err != nil || !bytes.Equal(innerJSON, wireJSON) {
				t.Fatal("inner Frame JSON differs from typed transaction")
			}
			payload, err := rlp.EncodeToBytes(inner)
			if err != nil || !bytes.Equal(payload, v.RawTransaction[1:]) {
				t.Fatal("inner Frame RLP differs from typed payload")
			}
			if err := rlp.DecodeBytes(payload, &inner); err != nil {
				t.Fatal(err)
			}
			check(NewTx(&inner))
		})
	}
}

func basicFrameTx() *FrameTx {
	return &FrameTx{ChainID: big.NewInt(57), Sender: common.Address{0: 1}, Frames: []Frame{{Value: new(big.Int)}}, MaxFee: big.NewInt(1000000), Tip: new(big.Int)}
}

func testFrameProof() Frame {
	proof := Frame{Mode: FrameModeProof, Value: new(big.Int), Data: make([]byte, frameClaimSize+2)}
	proof.Data[0] = 1
	return proof
}

func TestFrameTxGasLimits(t *testing.T) {
	f := basicFrameTx()
	check := func(intrinsic, floor, total uint64) {
		t.Helper()
		a, b, c, err := f.GasLimits()
		if err != nil || a != intrinsic || b != floor || c != total {
			t.Fatalf("got %d,%d,%d,%v want %d,%d,%d", a, b, c, err, intrinsic, floor, total)
		}
	}
	const intrinsic = 12475 + 32
	const floor = 12475 + 128
	if FrameMinGas != floor {
		t.Fatalf("wrong Frame receipt lower bound: have %d want %d", FrameMinGas, floor)
	}
	check(intrinsic, floor, floor)
	f.Nonce = 256
	check(12475+4*(4+3*3), 12475+4*64, 12475+4*64)
	f.Nonce = 0
	f.Frames[0].ExecutionGas = frameExecutionCap - intrinsic
	f.Frames[0].StateGas = 120000
	check(intrinsic, floor, frameExecutionCap+120000)
	f.Frames[0] = testFrameProof()
	check(intrinsic+4*(63+4+2*4), floor+64*66, floor+64*66)
	f.Frames[0].Data[65] = 0xff
	check(intrinsic+4*(63+4+2*4), floor+64*66, floor+64*66)
	f.Frames[0] = Frame{Mode: FrameModeSender, Value: big.NewInt(1)}
	check(intrinsic, floor, floor)
	f.Frames[0].Target = &f.Sender
	check(intrinsic, floor, floor)
	f.Frames[0].Target = &common.Address{0: 2}
	check(intrinsic+6000, floor+6000, floor+6000)
	f.Frames[0] = Frame{Value: new(big.Int), StateGas: math.MaxUint64 - floor}
	check(intrinsic, floor, math.MaxUint64)
	f.Frames[0] = Frame{Value: new(big.Int), Data: make([]byte, (frameExecutionCap-floor)/64)}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	f.Frames[0].Data = append(f.Frames[0].Data, 0)
	if !errors.Is(f.Validate(), errFrameGas) {
		t.Fatal("accepted calldata above floor")
	}
}

func TestFrameTxFeeBudget(t *testing.T) {
	const gas = 12603
	f := basicFrameTx()
	f.MaxFee = big.NewInt(gas*3 + 1)
	f.Tip = big.NewInt(2)
	base := big.NewInt(2)
	reserve, price, err := f.FeeBudget(base)
	if err != nil || reserve.Cmp(f.MaxFee) != 0 || price.Cmp(big.NewInt(3)) != 0 {
		t.Fatalf("reserve %v price %v err %v", reserve, price, err)
	}
	serialized := NewTx(f)
	if serialized.Gas() != gas || serialized.GasFeeCap().Int64() != 3 || serialized.GasPrice().Int64() != 3 || serialized.GasTipCap().Int64() != 2 ||
		serialized.EffectiveGasTipValue(base).Int64() != 1 || serialized.Cost().Cmp(f.MaxFee) != 0 {
		t.Fatal("fee accessors disagree with aggregate budget")
	}
	if got := serialized.inner.effectiveGasPrice(new(big.Int), base); got.Cmp(price) != 0 {
		t.Fatalf("price %v", got)
	}
	for _, test := range []struct{ used, want uint64 }{{0, 0}, {5000, 20000}, {10000, gas*3 + 1}, {gas, gas*3 + 1}} {
		got, err := f.ChargedFee(test.used, base)
		if err != nil || got.Uint64() != test.want {
			t.Fatalf("used %d, charge %v, err %v", test.used, got, err)
		}
	}
	if _, err = f.ChargedFee(gas+1, base); !errors.Is(err, errFrameGas) {
		t.Fatal("accepted excess paid gas")
	}
	f.Tip.Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	if got, _, err := f.FeeBudget(base); err != nil || got.Cmp(f.MaxFee) != 0 {
		t.Fatal("full-width priority cap multiplication wrapped")
	}
	if _, _, err := f.FeeBudget(f.Tip); !errors.Is(err, ErrGasFeeCapTooLow) {
		t.Fatal("accepted excess base")
	}
	f.MaxFee.SetInt64(gas*2 - 1)
	if _, _, err := f.FeeBudget(base); !errors.Is(err, ErrGasFeeCapTooLow) {
		t.Fatal("accepted underpriced aggregate fee")
	}
	f.MaxFee.SetInt64(gas * 10)
	f.Tip.SetInt64(0)
	if got, _, err := f.FeeBudget(base); err != nil || got.Uint64() != gas*2 {
		t.Fatal("zero tip overcharged")
	}
}

func TestFrameTxRejectStatic(t *testing.T) {
	expiry := Frame{Mode: FrameModeVerify, Target: &frameExpiryVerifier, Data: make([]byte, 8), Value: new(big.Int)}
	for name, mutate := range map[string]func(*FrameTx){
		"max-nonce":    func(f *FrameTx) { f.Nonce = math.MaxUint64 },
		"large-chain":  func(f *FrameTx) { f.ChainID.Lsh(big.NewInt(1), 256) },
		"large-budget": func(f *FrameTx) { f.MaxFee.Lsh(big.NewInt(1), 256) },
		"large-tip":    func(f *FrameTx) { f.Tip.Lsh(big.NewInt(1), 256) },
		"large-value":  func(f *FrameTx) { f.Frames[0].Mode = FrameModeSender; f.Frames[0].Value.Lsh(big.NewInt(1), 256) },
		"empty":        func(f *FrameTx) { f.Frames = nil },
		"65-frames": func(f *FrameTx) {
			for len(f.Frames) <= 64 {
				f.Frames = append(f.Frames, f.Frames[0])
			}
		},
		"mode":  func(f *FrameTx) { f.Frames[0].Mode = 4 },
		"flags": func(f *FrameTx) { f.Frames[0].Flags = 8 },
		"bad-target": func(f *FrameTx) {
			f.Frames[0].Target = &common.Address{1: 1}
			f.Frames[0].Flags = FrameApproveExecution
		},
		"value": func(f *FrameTx) { f.Frames[0].Value.SetUint64(1) },
		"verify-batch": func(f *FrameTx) {
			f.Frames = append(f.Frames, Frame{Mode: FrameModeVerify, Value: new(big.Int)})
			f.Frames[0].Flags = FrameAtomicBatch
		},
		"batch-approval": func(f *FrameTx) {
			f.Frames = append(f.Frames, Frame{Flags: 1, Value: new(big.Int)})
			f.Frames[0].Flags = FrameAtomicBatch
		},
		"last-batch":       func(f *FrameTx) { f.Frames[0].Flags = FrameAtomicBatch },
		"late-proof":       func(f *FrameTx) { f.Frames = append(f.Frames, testFrameProof()) },
		"proof-state":      func(f *FrameTx) { f.Frames[0] = testFrameProof(); f.Frames[0].StateGas = 1 },
		"proof-flags":      func(f *FrameTx) { f.Frames[0] = testFrameProof(); f.Frames[0].Flags = 1 },
		"short-proof":      func(f *FrameTx) { f.Frames[0] = testFrameProof(); f.Frames[0].Data = f.Frames[0].Data[:63] },
		"zero-key":         func(f *FrameTx) { f.Frames[0] = testFrameProof(); f.Frames[0].Data[0] = 0 },
		"expiry-length":    func(f *FrameTx) { f.Frames[0] = expiry; f.Frames[0].Data = nil },
		"expiry-flags":     func(f *FrameTx) { f.Frames[0] = expiry; f.Frames[0].Flags = FrameApprovePayment },
		"expiry-state":     func(f *FrameTx) { f.Frames[0] = expiry; f.Frames[0].StateGas = 1 },
		"expiry-duplicate": func(f *FrameTx) { f.Frames = []Frame{expiry, expiry} },
		"execution":        func(f *FrameTx) { f.Frames[0].ExecutionGas = frameExecutionCap - 12507 + 1 },
		"state-wrap": func(f *FrameTx) {
			f.Frames[0].StateGas = math.MaxUint64
			f.Frames = append(f.Frames, Frame{Value: new(big.Int), StateGas: 32})
		},
		"sum-overflow": func(f *FrameTx) { f.Frames[0].StateGas = math.MaxUint64 - 12602 },
	} {
		t.Run(name, func(t *testing.T) {
			f := basicFrameTx()
			mutate(f)
			if f.Validate() == nil {
				t.Fatal("invalid static transaction accepted")
			}
			tx := NewTx(f)
			if _, err := tx.MarshalBinary(); err == nil {
				t.Fatal("encoded invalid transaction")
			}
			body, err := rlp.EncodeToBytes(f.fields(false))
			if err != nil {
				t.Fatal(err)
			}
			if new(Transaction).UnmarshalBinary(append([]byte{6}, body...)) == nil {
				t.Fatal("decoded invalid transaction")
			}
		})
	}
}

func TestFrameTxWireShape(t *testing.T) {
	f := basicFrameTx()
	encode := func(data any) []byte {
		body, err := rlp.EncodeToBytes(data)
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte{6}, body...)
	}
	reject := func(raw []byte) {
		t.Helper()
		if new(Transaction).UnmarshalBinary(raw) == nil {
			t.Fatalf("accepted %x", raw)
		}
	}
	raw := encode(f.fields(false))
	reject(append(raw, 0))
	reject(raw[:len(raw)-1])
	for _, bad := range []struct {
		index int
		value any
	}{
		{1, []byte{}}, {1, []any{uint64(1)}}, {2, []byte{0}}, {3, []byte{1}}, {5, []any{uint64(2)}},
		{6, []byte{}}, {6, []common.Hash{{1}}},
	} {
		fields := f.fields(false)
		fields[bad.index] = bad.value
		reject(encode(fields))
	}
	for _, bad := range []struct {
		index int
		value any
	}{
		{0, []byte{0}}, {1, uint64(256)}, {2, []byte{1}}, {2, []any{}}, {3, []any{uint64(1)}}, {4, []byte{0}}, {5, []any{}},
	} {
		fields := f.fields(false)
		fields[4].([]any)[0].([]any)[bad.index] = bad.value
		reject(encode(fields))
	}
	fields := f.fields(false)
	reject(encode(append(fields[:1:1], fields[2:]...)))
	f.Frames[0] = testFrameProof()
	reject(encode(f.fields(true)))
}

func TestFrameTxSignerAndCopy(t *testing.T) {
	frame := basicFrameTx()
	frame.Frames[0] = testFrameProof()
	frame.Frames[0].Target = &common.Address{18: 1, 19: 2}
	tx := NewTx(frame)
	id, signing := tx.Hash(), tx.FrameSigningHash()
	for _, f := range []*FrameTx{frame, tx.FrameTx()} {
		f.ChainID.SetInt64(13)
		f.Sender[0] = 99
		f.MaxFee.SetUint64(3)
		f.Tip.SetUint64(1)
		f.Frames[0].Value.SetUint64(9)
		f.Frames[0].Flags = 7
		f.Frames[0].Target[18] = 3
		f.Frames[0].Data[0] = 5
	}
	tx.ChainId().SetInt64(13)
	if check := NewTx(tx.FrameTx()); check.Hash() != id || check.FrameSigningHash() != signing {
		t.Fatal("aliased frame transaction fields")
	}
	standard := NewTx(&LegacyTx{})
	if standard.FrameTx() != nil || standard.FrameSigningHash() != (common.Hash{}) {
		t.Fatal("legacy transaction exposed Frame data")
	}
	if !tx.Protected() || tx.To() != nil || len(tx.Data()) != 0 || tx.Value().Sign() != 0 || tx.BlobHashes() != nil {
		t.Fatal("incorrect Frame projection")
	}
	signer := LatestSignerForChainID(big.NewInt(57))
	for _, s := range []Signer{signer, NewLondonSigner(big.NewInt(57)), NewPragueSigner(big.NewInt(57))} {
		if got, err := Sender(s, tx); err != nil || got != basicFrameTx().Sender {
			t.Fatalf("sender=%x err=%v", got, err)
		}
		if _, _, _, err := s.SignatureValues(tx, nil); !errors.Is(err, ErrTxTypeNotSupported) {
			t.Fatal("ECDSA accepted")
		}
	}
	if _, err := Sender(LatestSignerForChainID(big.NewInt(5700)), tx); !errors.Is(err, ErrInvalidChainId) {
		t.Fatal("wrong chain signer accepted")
	}
	if _, err := Sender(NewEIP155Signer(big.NewInt(57)), tx); !errors.Is(err, ErrTxTypeNotSupported) {
		t.Fatal("legacy signer accepted")
	}
	if _, err := SignTx(tx, signer, nil); !errors.Is(err, ErrTxTypeNotSupported) {
		t.Fatal("signed Frame with ECDSA")
	}
	if _, err := tx.WithSignature(signer, nil); !errors.Is(err, ErrTxTypeNotSupported) {
		t.Fatal("attached ECDSA to Frame")
	}
	other := basicFrameTx()
	other.Sender[0] = 7
	raw, err := NewTx(other).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.UnmarshalBinary(raw); err != nil {
		t.Fatal(err)
	}
	got, err := Sender(signer, tx)
	if err != nil || got != other.Sender || tx.Hash() == id || tx.Size() != uint64(len(raw)) {
		t.Fatal("stale decode cache")
	}
}

func TestFrameTxJSONConsistency(t *testing.T) {
	tx := NewTx(basicFrameTx())
	raw, err := json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "raw")
	fields["v"], fields["r"], fields["s"] = "0x0", "0x0", "0x0"
	check := func(want bool) {
		t.Helper()
		b, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		var decoded Transaction
		err = json.Unmarshal(b, &decoded)
		if (err == nil) != want || (want && decoded.Hash() != tx.Hash()) {
			t.Fatalf("unexpected decode result: %s err=%v", b, err)
		}
	}
	check(true)
	for key, bad := range map[string]any{
		"nonceKeys": []string{"0x1"}, "blobVersionedHashes": []common.Hash{{1}},
		"frameProfile": "private", "maxTotalFee": nil, "frames": nil, "sender": nil,
		"from": common.Address{5: 1}, "value": "0x1", "input": "0x00", "to": common.Address{},
		"v": "0x1", "r": "0x1", "s": "0x1", "yParity": "0x0", "hash": common.Hash{0: 1},
		"gas": "0x1", "maxFeePerGas": "0x1", "raw": "0x06c0", "maxPriorityFeePerGas": nil,
	} {
		good := fields[key]
		fields[key] = bad
		check(false)
		fields[key] = good
	}
	entry := fields["frames"].([]any)[0].(map[string]any)
	for key, bad := range map[string]any{"mode": "0x100", "flags": "0x100", "limits": nil, "value": nil, "data": nil} {
		good := entry[key]
		entry[key] = bad
		check(false)
		entry[key] = good
	}
}

func TestFrameTxTransferProjection(t *testing.T) {
	f := basicFrameTx()
	first, second := common.Address{0: 2}, common.Address{0: 3}
	f.Frames = []Frame{
		{Mode: FrameModeSender, Value: big.NewInt(40)},
		{Mode: FrameModeSender, Target: &f.Sender, Value: big.NewInt(50)},
		{Mode: FrameModeSender, Target: &first, Value: big.NewInt(60), Flags: FrameAtomicBatch},
		{Mode: FrameModeSender, Target: &second, Value: big.NewInt(70)},
	}
	original := NewTx(f)
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Transaction
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, tx := range []*Transaction{original, &decoded} {
		if tx.Value().Uint64() != 130 || tx.Cost().Uint64() != 1000130 || tx.To() != nil || tx.Hash() != original.Hash() {
			t.Fatal("incorrect external transfer projection")
		}
	}
	f.Frames[2].Value.Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	if !errors.Is(f.Validate(), errFrameWire) {
		t.Fatal("accepted overflowing external transfer projection")
	}
}

func TestFrameTxJSONProfile(t *testing.T) {
	b, err := json.Marshal(NewTx(basicFrameTx()))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	fields["hash"] = common.Hash{}
	reject := func() {
		t.Helper()
		b, err = json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, new(Transaction)); err == nil {
			t.Fatal("accepted inconsistent Frame JSON")
		}
	}
	reject()
	delete(fields, "hash")
	fields["v"], fields["r"], fields["s"] = "0x0", "0x0", "0x0"
	fields["type"] = "0x0"
	reject()
	delete(fields, "type")
	reject()
}

func TestFrameRequireTrueScope(t *testing.T) {
	target := common.Address{19: 42}
	// Include an extra frame so an otherwise legal continuation bit can
	// never be the reason a malformed checked call is rejected.
	for _, mode := range []uint8{FrameModeDefault, FrameModeVerify, FrameModeSender, FrameModeProof} {
		f := basicFrameTx()
		f.Frames = append(f.Frames, Frame{Mode: FrameModeSender, Value: new(big.Int)})
		first := &f.Frames[0]
		if mode == FrameModeProof {
			*first = testFrameProof()
		}
		first.Mode = mode
		for _, address := range []*common.Address{nil, &f.Sender, &target} {
			first.Target = address
			for flags := 0; flags <= math.MaxUint8; flags++ {
				if flags&8 == 0 {
					continue
				}
				first.Flags = uint8(flags)
				allowed := mode == FrameModeSender && address != nil && *address != f.Sender && (flags == 8 || flags == 12)
				if (f.Validate() == nil) != allowed {
					t.Fatalf("invalid flag decision mode=%d target=%v flags=%#x", mode, address, flags)
				}
				body, err := rlp.EncodeToBytes(f.fields(false))
				if err != nil {
					t.Fatal(err)
				}
				var tx Transaction
				if (tx.UnmarshalBinary(append([]byte{FrameTxType}, body...)) == nil) != allowed {
					t.Fatalf("wire mismatch mode=%d target=%v flags=%#x", mode, address, flags)
				}
			}
		}
	}
}

func TestFrameRequireTrueWire(t *testing.T) {
	if FrameRequireTrue != 0x08 {
		t.Fatal("changed signed return flag")
	}
	for _, flags := range []uint8{0, FrameAtomicBatch} {
		f := basicFrameTx()
		f.Frames = []Frame{
			{Mode: FrameModeSender, Target: &common.Address{19: 42}, Flags: flags, Value: big.NewInt(11), ExecutionGas: 22000, Data: []byte{1, 2, 3}},
			{Mode: FrameModeSender, Value: new(big.Int)},
		}
		old := NewTx(f)
		f.Frames[0].Flags |= FrameRequireTrue
		tx := NewTx(f)
		if tx.FrameSigningHash() == old.FrameSigningHash() || tx.Hash() == old.Hash() || tx.Gas() != old.Gas() || tx.Size() != old.Size() {
			t.Fatal("return flag must bind both hashes at the same gas and wire size")
		}
		raw, err := tx.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(tx)
		if err != nil {
			t.Fatal(err)
		}
		var binaryTx, jsonTx Transaction
		if err = binaryTx.UnmarshalBinary(raw); err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(data, &jsonTx); err != nil {
			t.Fatal(err)
		}
		for _, decoded := range []*Transaction{&binaryTx, &jsonTx} {
			if decoded.Hash() != tx.Hash() || decoded.FrameSigningHash() != tx.FrameSigningHash() || decoded.FrameTx().Frames[0].Flags != flags|FrameRequireTrue {
				t.Fatal("lost signed flag")
			}
		}
	}
}
