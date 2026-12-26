// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

// Package shrincs verifies the SHA-256 SHRINCS profile used by SYSCOIN
// PROOF frames. It follows zkSYS dev-shrincs fixed verification (empty context,
// 32-byte message) with the corrected eight-byte WOTS+C grinding pad.
package shrincs

import (
	"crypto/sha256"
	"encoding/binary"
)

const (
	n = 16
	// PublicKeySize covers the seed, stateless root and stateful root.
	PublicKeySize  = 3 * n
	rootHeight     = 255
	msgDigits      = 2 * n
	checksumDigits = 3
	wotsChains     = msgDigits + checksumDigits
	forsTrees      = 10
	forsHeight     = 13
	xmssHeight     = 9
	layers         = 5
	statelessSize  = 1 + n + forsTrees*(forsHeight+1)*n + layers*(wotsChains+xmssHeight)*n
)

// The two trees use disjoint domains in the compressed address.
const (
	wotsHash   = 0
	wotsPK     = 1
	xmssTree   = 2
	forsTree   = 3
	forsRoots  = 4
	wotsCHash  = 16
	wotsCPK    = 17
	fxmssTree  = 18
	wotsCGrind = 22
)

type node [n]byte
type seed [sha256.BlockSize]byte

// Verify checks a frame signature over the resolved digest. The indicator
// determines the entire wire length, including the variable-width leaf index.
func Verify(publicKey, digest, signature []byte) bool {
	if len(publicKey) != PublicKeySize || len(digest) != sha256.Size || len(signature) == 0 {
		return false
	}
	var prefix seed
	copy(prefix[:], publicKey[:n])
	if signature[0] == rootHeight {
		return len(signature) == statelessSize && prefix.stateless(publicKey, digest, signature)
	}
	depth := rootHeight - int(signature[0])
	indexBytes := (min(depth, 64) + 7) / 8
	if len(signature) != 1+n+indexBytes+2+msgDigits*n+depth*n {
		return false
	}
	var index uint64
	for _, b := range signature[1+n : 1+n+indexBytes] {
		index = index<<8 | uint64(b)
	}
	// Above depth 64, the omitted high bits are implicitly zero.
	if index>>depth != 0 {
		return false
	}
	return prefix.stateful(publicKey, digest, signature, indexBytes, index)
}

func sum(parts ...[]byte) [sha256.Size]byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

func truncate(digest [sha256.Size]byte) node {
	return node(digest[:n])
}

// On the stateful path layer and tree encode node height and index.
func address(layer byte, tree uint64, kind byte, key, height, index uint32) [22]byte {
	var a [22]byte
	a[0] = layer
	binary.BigEndian.PutUint64(a[1:], tree)
	a[9] = kind
	binary.BigEndian.PutUint32(a[10:], key)
	binary.BigEndian.PutUint32(a[14:], height)
	binary.BigEndian.PutUint32(a[18:], index)
	return a
}

func (s *seed) parent(a [22]byte, child node, sibling []byte, right bool) node {
	if right {
		return truncate(sum(s[:], a[:], sibling, child[:]))
	}
	return truncate(sum(s[:], a[:], child[:], sibling))
}

func digits(message node) ([wotsChains]byte, int) {
	var d [wotsChains]byte
	var total int
	for i, b := range message {
		d[2*i], d[2*i+1] = b>>4, b&15
		total += int(d[2*i] + d[2*i+1])
	}
	return d, total
}

func (s *seed) wots(layer byte, tree uint64, key uint32, hashType, pkType byte, starts, values []byte) node {
	var tips [wotsChains * n]byte
	for i, start := range starts {
		v := node(values[i*n:])
		for step := start; step < 15; step++ {
			a := address(layer, tree, hashType, key, uint32(i), uint32(step))
			v = truncate(sum(s[:], a[:], v[:]))
		}
		copy(tips[i*n:], v[:])
	}
	a := address(layer, tree, pkType, key, 0, 0)
	return truncate(sum(s[:], a[:], tips[:len(starts)*n]))
}

func (s *seed) stateful(pk, message, sig []byte, indexBytes int, index uint64) bool {
	height, r := sig[0], sig[1:1+n]
	a := address(height, index, wotsCGrind, 0, 0, 0)
	// The empty context is encoded as two zero bytes. Each signature path
	// also commits to the other path's public root.
	inner := sum(r, pk[:n], pk[2*n:], a[:9], []byte{0, 0}, pk[n:2*n], message)
	digest := sum(r, pk[:n], inner[:], a[:9])
	proof := sig[1+n+indexBytes:]
	var pad [8]byte
	ground := sum(s[:], a[:10], digest[:], pad[:], proof[:2])
	starts, total := digits(truncate(ground))
	if total != 240 {
		return false
	}
	v := s.wots(height, index, 0, wotsCHash, wotsCPK, starts[:msgDigits], proof[2:])
	path := proof[2+msgDigits*n:]
	for len(path) != 0 {
		height++
		a = address(height, index>>1, fxmssTree, 0, 0, 0)
		v = s.parent(a, v, path[:n], index&1 != 0)
		index >>= 1
		path = path[n:]
	}
	return v == node(pk[2*n:])
}

func (s *seed) stateless(pk, message, sig []byte) bool {
	r := sig[1 : 1+n]
	inner := sum(r, pk[:n], pk[n:2*n], []byte{0, 0}, pk[2*n:], message)
	digest := sum(r, pk[:n], inner[:], []byte{0, 0, 0, 0})
	// FORS consumes the first 130 bits. Tree and leaf each start at
	// the next byte boundary, taking the low 36 and 9 bits respectively.
	tree := uint64(digest[17]&15)<<32 | uint64(binary.BigEndian.Uint32(digest[18:]))
	leaf := uint32(binary.BigEndian.Uint16(digest[22:])) & 511
	path := sig[1+n:]
	var roots [forsTrees * n]byte
	for i := range forsTrees {
		index := uint32(i)
		for bit := i * forsHeight; bit < (i+1)*forsHeight; bit++ {
			index = index<<1 | uint32((digest[bit/8]>>(7-bit%8))&1)
		}
		a := address(0, tree, forsTree, leaf, 0, index)
		v := truncate(sum(s[:], a[:], path[:n]))
		path = path[n:]
		for level := uint32(1); level <= forsHeight; level++ {
			a = address(0, tree, forsTree, leaf, level, index>>1)
			v = s.parent(a, v, path[:n], index&1 != 0)
			index >>= 1
			path = path[n:]
		}
		copy(roots[i*n:], v[:])
	}
	a := address(0, tree, forsRoots, leaf, 0, 0)
	v := truncate(sum(s[:], a[:], roots[:]))
	for layer := byte(0); layer < layers; layer++ {
		starts, total := digits(v)
		checksum := msgDigits*15 - total
		starts[32], starts[33], starts[34] = byte(checksum>>8), byte(checksum>>4)&15, byte(checksum)&15
		v = s.wots(layer, tree, leaf, wotsHash, wotsPK, starts[:], path)
		path = path[wotsChains*n:]
		for level := uint32(1); level <= xmssHeight; level++ {
			a = address(layer, tree, xmssTree, 0, level, leaf>>1)
			v = s.parent(a, v, path[:n], leaf&1 != 0)
			leaf >>= 1
			path = path[n:]
		}
		leaf = uint32(tree & 511)
		tree >>= xmssHeight
	}
	return v == node(pk[n:2*n])
}
