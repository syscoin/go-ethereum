// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package podaproof

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestEnvelope(t *testing.T) {
	wire := []byte{0, 1, 255}
	blob, err := Pack(wire)
	if err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString("011e331cf60057c9018eb708577e8810026f49fab65a4f191eaee62d3e7441b4f0")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(blob, key)
	if err != nil || !bytes.Equal(got, wire) {
		t.Fatalf("wire %x: %v", got, err)
	}
	different := append([]byte("SYSGKR02"), wire...)
	differentKey := VersionHash(different)
	for _, tc := range []struct {
		name      string
		blob, key []byte
	}{
		{"no domain", wire, key}, {"empty proof", []byte(magic), key},
		{"different profile", different, differentKey[:]}, {"legacy digest", blob, key[1:]},
		{"changed bytes", append(bytes.Clone(blob), 0), key}, {"oversized", make([]byte, MaxSize+1), key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Open(tc.blob, tc.key); err == nil {
				t.Fatal("invalid envelope accepted")
			}
		})
	}
}
func TestEnvelopeSize(t *testing.T) {
	for _, n := range []int{0, MaxSize - len(magic) + 1} {
		if _, err := Pack(make([]byte, n)); err == nil {
			t.Fatalf("accepted %d wire bytes", n)
		}
	}
	blob, err := Pack(make([]byte, MaxSize-len(magic)))
	if err != nil || len(blob) != MaxSize {
		t.Fatalf("maximum blob: %d, %v", len(blob), err)
	}
}
