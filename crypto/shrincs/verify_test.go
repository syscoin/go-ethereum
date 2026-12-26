// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

package shrincs

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// SYSCOIN: pin the NEVM verifier to the cross-client vectors.

type testVector struct {
	Name      string
	PublicKey string
	Digest    string
	Signature string
}

func vectors(t testing.TB, file string, want int) []testVector {
	t.Helper()
	data, err := os.ReadFile("testdata/" + file + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var set []testVector
	if err := json.Unmarshal(data, &set); err != nil {
		t.Fatal(err)
	}
	if len(set) != want {
		t.Fatalf("got %d vectors, want %d", len(set), want)
	}
	return set
}

func decode(t testing.TB, text string) []byte {
	t.Helper()
	b, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSHRINCSReference(t *testing.T) {
	for _, tc := range append(vectors(t, "pali", 4), vectors(t, "depths", 7)...) {
		t.Run(tc.Name, func(t *testing.T) {
			pk := decode(t, tc.PublicKey)
			digest := decode(t, tc.Digest)
			sig := decode(t, tc.Signature)
			if !Verify(pk, digest, sig) {
				t.Fatal("reference signature rejected")
			}
			if sig[0] == 254 {
				indexOverflow := bytes.Clone(sig)
				indexOverflow[17] |= 0x80
				if Verify(pk, digest, indexOverflow) {
					t.Fatal("accepted leaf outside the one-bit tree")
				}
			}
			for _, field := range []struct {
				label     string
				value     []byte
				positions []int
			}{
				{"public key", pk, []int{0, 16, 32}},
				{"message", digest, []int{0, 31}},
				{"signature", sig, []int{0, 1, 17, len(sig) / 2, len(sig) - 1}},
			} {
				for _, i := range field.positions {
					field.value[i] ^= 1
					if Verify(pk, digest, sig) {
						t.Fatalf("accepted changed %s byte %d", field.label, i)
					}
					field.value[i] ^= 1
				}
			}
			if Verify(pk[:47], digest, sig) || Verify(pk, digest[:31], sig) ||
				Verify(pk, digest, sig[:len(sig)-1]) || Verify(pk, digest, append(bytes.Clone(sig), 0)) {
				t.Fatal("accepted incorrect wire length")
			}
			if !Verify(pk, digest, sig) {
				t.Fatal("verification changed inputs")
			}
		})
	}
}

func TestSHRINCSLengths(t *testing.T) {
	var pk [PublicKeySize]byte
	var digest [32]byte
	if Verify(pk[:], digest[:], nil) {
		t.Fatal("accepted empty signature")
	}
	// Verify every header boundary without a signature-dependent allocation.
	var buf [statelessSize + 1]byte
	for depth := 0; depth <= 255; depth++ {
		buf[0] = byte(255 - depth)
		length := 5777
		if depth > 0 {
			length = 531 + min(8, (depth+7)/8) + depth*16
		}
		for _, length := range []int{1, length - 1, length, length + 1} {
			if Verify(pk[:], digest[:], buf[:length]) {
				t.Fatalf("accepted zero key and empty proof contents, depth %d length %d", depth, length)
			}
		}
	}
}

func BenchmarkSHRINCS(b *testing.B) {
	for _, tc := range vectors(b, "pali", 4)[:2] {
		b.Run(tc.Name, func(b *testing.B) {
			pk := decode(b, tc.PublicKey)
			digest := decode(b, tc.Digest)
			sig := decode(b, tc.Signature)
			b.ReportAllocs()
			for b.Loop() {
				if !Verify(pk, digest, sig) {
					b.Fatal("reference signature rejected")
				}
			}
		})
	}
}
