// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

// Package podaproof encodes the v1 zkSYS GKR proof envelope carried in an ordinary
// Syscoin Blake2s PoDA blob. The PoDA key authenticates transport bytes. The
// settlement verifier authenticates the batch statement and recursion identity.
package podaproof

import (
	"bytes"
	"errors"

	"golang.org/x/crypto/blake2s"
)

const (
	magic = "SYSGKR01"
	// MaxSize is Core's MAX_NEVM_DATA_BLOB, including the envelope prefix.
	MaxSize        = 2 * 1024 * 1024
	blake2sVersion = 0x01
)

// Pack accepts the generated verifier's raw fallback calldata. The authenticated
// public input and recursion hash are returned by the verifier, never declared
// by the proof publisher in an additional header.
func Pack(wire []byte) ([]byte, error) {
	if len(wire) == 0 || len(wire) > MaxSize-len(magic) {
		return nil, errors.New("invalid GKR wire length")
	}
	return append([]byte(magic), wire...), nil
}

// VersionHash includes Core's algorithm byte. The legacy Keccak format uses a
// bare digest and must not alias the typed key at this boundary.
func VersionHash(blob []byte) [33]byte {
	digest := blake2s.Sum256(blob)
	var key [33]byte
	key[0] = blake2sVersion
	copy(key[1:], digest[:])
	return key
}

// Open checks the independently expected PoDA key before exposing the wire to
// the verifier. The returned slice aliases blob.
func Open(blob, expectedKey []byte) ([]byte, error) {
	if len(blob) <= len(magic) || len(blob) > MaxSize || !bytes.HasPrefix(blob, []byte(magic)) {
		return nil, errors.New("invalid GKR proof envelope")
	}
	key := VersionHash(blob)
	if !bytes.Equal(key[:], expectedKey) {
		return nil, errors.New("Blake2s PoDA key mismatch")
	}
	return blob[len(magic):], nil
}
