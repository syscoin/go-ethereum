// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package podaproof

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

// Private v1 bounds the publication carried in signed calldata independently of
// the larger proof body. The two branches grow logarithmically in the Core block.
const MaxWitnessSize = 32 * 1024
const MaxPublicationDistance = 256
const maxCoreTransactions = 4_000_000 / (4 * 60)

var referenceSelector = crypto.Keccak256([]byte("submitBlake2s(uint64,bytes32,bytes32,bytes)"))[:4]

type inclusionWitness struct {
	Header          [80]byte
	Coinbase        []byte
	Transaction     []byte
	Count           uint32
	Index           uint32
	CoinbasePath    []chainhash.Hash
	TransactionPath []chainhash.Hash
}

func merkleParent(a, b chainhash.Hash) chainhash.Hash {
	var pair [64]byte
	copy(pair[:32], a[:])
	copy(pair[32:], b[:])
	return chainhash.DoubleHashH(pair[:])
}

// A duplicated final node has no sibling in the encoded branch. Equal
// distinct siblings are rejected for the same malleation reason as in Core.
func branchRoot(leaf chainhash.Hash, index, count uint32, path []chainhash.Hash) (chainhash.Hash, bool) {
	if count < 2 || count > maxCoreTransactions || index >= count {
		return chainhash.Hash{}, false
	}
	for count > 1 {
		switch {
		case index^1 >= count:
			leaf = merkleParent(leaf, leaf)
		case len(path) == 0 || leaf == path[0]:
			return chainhash.Hash{}, false
		default:
			other := path[0]
			path = path[1:]
			if index&1 != 0 {
				leaf = merkleParent(other, leaf)
			} else {
				leaf = merkleParent(leaf, other)
			}
		}
		index /= 2
		count = (count + 1) / 2
	}
	return leaf, len(path) == 0
}

func (p *Publication) compact(key []byte) ([]byte, error) {
	if _, err := p.Verify(key); err != nil {
		return nil, err
	}
	w := inclusionWitness{Index: p.Index, Count: uint32(len(p.Siblings))}
	h, _ := hex.DecodeString(p.Header)
	copy(w.Header[:], h)
	w.Coinbase, _ = hex.DecodeString(p.Coinbase)
	w.Transaction, _ = hex.DecodeString(p.Transaction)
	leaves := make([]chainhash.Hash, w.Count)
	for i, id := range p.Siblings {
		_ = chainhash.Decode(&leaves[i], id)
	}
	index := int(p.Index)
	for len(leaves) > 1 {
		w.CoinbasePath = append(w.CoinbasePath, leaves[1])
		if index^1 < len(leaves) {
			w.TransactionPath = append(w.TransactionPath, leaves[index^1])
		}
		for i := 0; i < len(leaves); i += 2 {
			j := min(i+1, len(leaves)-1)
			leaves[i/2] = merkleParent(leaves[i], leaves[j])
		}
		index /= 2
		leaves = leaves[:(len(leaves)+1)/2]
	}
	return rlp.EncodeToBytes(&w)
}

// Reference is the sender's expected batch and the block-qualified, typed
// PoDA publication of the verifier wire. All three values are signed.
type Reference struct {
	Height      uint64
	Key         [33]byte
	Batch       common.Hash
	Publication *PublishedProof
}

func (p *Publication) Calldata(height uint64, key [33]byte, batch common.Hash) ([]byte, error) {
	w, err := p.compact(key[:])
	if err != nil {
		return nil, err
	}
	if len(w) > MaxWitnessSize {
		return nil, errors.New("oversized private proof publication")
	}
	out := make([]byte, 4+5*32+(len(w)+31)/32*32)
	copy(out, referenceSelector)
	binary.BigEndian.PutUint64(out[28:36], height)
	copy(out[36:68], key[1:])
	copy(out[68:100], batch[:])
	out[131] = 128
	binary.BigEndian.PutUint64(out[156:164], uint64(len(w)))
	copy(out[164:], w)
	return out, nil
}

func MatchCalldata(input []byte) bool {
	return len(input) >= 4 && bytes.Equal(input[:4], referenceSelector)
}

// DecodeReference rejects noncanonical ABI padding and trailing data. A
// malformed reference cannot trigger an archive lookup.
func DecodeReference(input []byte) (*Reference, error) {
	if !MatchCalldata(input) || len(input) < 164 || len(input) > 164+MaxWitnessSize || !allZero(input[4:28]) ||
		!allZero(input[100:131]) || input[131] != 128 || !allZero(input[132:156]) {
		return nil, errors.New("invalid private proof declaration")
	}
	size := binary.BigEndian.Uint64(input[156:164])
	if size == 0 || size > MaxWitnessSize || uint64(len(input)) != 164+((size+31)/32)*32 || !allZero(input[164+size:]) {
		return nil, errors.New("invalid private proof witness length")
	}
	ref := &Reference{Height: binary.BigEndian.Uint64(input[28:36]), Batch: common.BytesToHash(input[68:100])}
	ref.Key[0] = blake2sVersion
	copy(ref.Key[1:], input[36:68])
	var w inclusionWitness
	if err := rlp.DecodeBytes(input[164:164+size], &w); err != nil {
		return nil, fmt.Errorf("invalid Core inclusion witness: %w", err)
	}
	if w.Index == 0 || w.Index >= w.Count {
		return nil, errors.New("invalid Core proof publication index")
	}
	tx, cb, commit, err := publicationTransactions(hex.EncodeToString(w.Transaction), hex.EncodeToString(w.Coinbase), ref.Key[:])
	if err != nil {
		return nil, err
	}
	txid := tx.TxHash()
	root, ok := branchRoot(txid, w.Index, w.Count, w.TransactionPath)
	cbRoot, cbOK := branchRoot(cb.TxHash(), 0, w.Count, w.CoinbasePath)
	if !ok || !cbOK || root != cbRoot || !bytes.Equal(root[:], w.Header[36:68]) {
		return nil, errors.New("Core inclusion witness root mismatch")
	}
	ref.Publication = pairedPublication(chainhash.DoubleHashH(w.Header[:]), txid, commit)
	return ref, nil
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
