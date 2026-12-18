// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Check native PROOF pricing and signatures against reference vectors.
package vm

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestSHRINCSFrame(t *testing.T) {
	if SHRINCSProofAddress != common.HexToAddress("0x0102") {
		t.Fatal("wrong verifier target")
	}
	for _, file := range []string{"pali", "depths"} {
		raw, err := os.ReadFile("../../crypto/shrincs/testdata/" + file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var cases []struct {
			Name, PublicKey, Digest, Signature, KeyHash string
			SignedGas                                   uint64
		}
		if err := json.Unmarshal(raw, &cases); err != nil {
			t.Fatal(err)
		}
		for _, tc := range cases {
			t.Run(tc.Name, func(t *testing.T) {
				pk := common.FromHex(tc.PublicKey)
				digest := common.HexToHash(tc.Digest)
				sig := common.FromHex(tc.Signature)
				key := sha256.Sum256(pk)
				if tc.KeyHash != "" && key != common.HexToHash(tc.KeyHash) {
					t.Fatal("Pali commitment mismatch")
				}
				data := bytes.Join([][]byte{key[:], make([]byte, 32), pk, sig}, nil)
				expected := map[int]uint64{
					548: 10_100, 564: 10_100, 580: 10_100, 660: 10_100,
					677: 20_100, 1563: 20_100, 1579: 20_100, 4619: 20_100,
					5777: 80_100,
				}[len(sig)]
				if gas, ok := SHRINCSProofGas(data); !ok || expected == 0 || gas != expected {
					t.Fatalf("minimum gas %d (%t), want %d", gas, ok, expected)
				}
				if !VerifySHRINCSFrame(data, digest, expected) || VerifySHRINCSFrame(data, digest, expected-1) {
					t.Fatal("incorrect minimum gas threshold")
				}
				if tc.SignedGas != 0 && !VerifySHRINCSFrame(data, digest, tc.SignedGas) {
					t.Fatal("rejected signed Pali budget")
				}
				wrongHash := digest
				wrongHash[31] ^= 1
				if VerifySHRINCSFrame(data, wrongHash, expected) {
					t.Fatal("zero claim digest did not resolve to signing hash")
				}
				copy(data[32:64], digest[:])
				if !VerifySHRINCSFrame(data, wrongHash, expected) {
					t.Fatal("explicit digest must override signing hash")
				}
				data[0] ^= 1
				if VerifySHRINCSFrame(data, digest, expected) {
					t.Fatal("accepted wrong key commitment")
				}
			})
		}
	}
}

func TestSHRINCSFrameGas(t *testing.T) {
	var data [113]byte
	for end := 0; end < 113; end++ {
		if _, ok := SHRINCSProofGas(data[:end]); ok || VerifySHRINCSFrame(data[:end], common.Hash{}, 80_100) {
			t.Fatalf("accepted missing path indicator, length %d", end)
		}
	}
	for indicator := 0; indicator <= 255; indicator++ {
		data[112] = byte(indicator)
		want := uint64(20_100)
		if indicator == 255 {
			want = 80_100
		} else if indicator >= 247 {
			want = 10_100
		}
		if gas, ok := SHRINCSProofGas(data[:]); !ok || gas != want {
			t.Fatalf("indicator %d, gas %d (%t), want %d", indicator, gas, ok, want)
		}
	}
}
