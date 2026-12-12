// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package podaproof

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/common"
)

// Publication is the block-qualified syscoingetspvproof record. Core's
// siblings field contains all transaction IDs, starting with the coinbase.
type Publication struct {
	Header      string   `json:"header"`
	Coinbase    string   `json:"coinbase"`
	Transaction string   `json:"transaction"`
	BlockHash   string   `json:"blockhash"`
	Siblings    []string `json:"siblings"`
	Index       uint32   `json:"index"`
}
type PublishedProof struct {
	CoreHash    chainhash.Hash
	TxID        chainhash.Hash
	NEVMHash    common.Hash
	TxRoot      common.Hash
	ReceiptRoot common.Hash
}

func strippedTx(raw string) (*wire.MsgTx, error) {
	// Each stripped byte costs four weight units under Core's four-million limit.
	if len(raw) > 2_000_000 {
		return nil, errors.New("oversized stripped Core transaction")
	}
	data, err := hex.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	r := bytes.NewReader(data)
	tx := new(wire.MsgTx)
	if err := tx.DeserializeNoWitness(r); err != nil {
		return nil, err
	}
	if r.Len() != 0 || len(tx.TxIn) == 0 || len(tx.TxOut) == 0 {
		return nil, errors.New("invalid stripped Core transaction")
	}
	return tx, nil
}
func coreMerkleRoot(leaves []chainhash.Hash) (chainhash.Hash, error) {
	for len(leaves) > 1 {
		for i := 0; i < len(leaves); i += 2 {
			right := i + 1
			if right == len(leaves) {
				right = i
			} else if leaves[i] == leaves[right] {
				return chainhash.Hash{}, errors.New("mutated Core transaction tree")
			}
			var pair [64]byte
			copy(pair[:32], leaves[i][:])
			copy(pair[32:], leaves[right][:])
			leaves[i/2] = chainhash.DoubleHashH(pair[:])
		}
		leaves = leaves[:(len(leaves)+1)/2]
	}
	return leaves[0], nil
}

// readPush consumes a single Bitcoin script push, including all PUSHDATA widths.
func readPush(script []byte) (data, rest []byte, ok bool) {
	if len(script) == 0 {
		return nil, nil, false
	}
	op := script[0]
	script = script[1:]
	var n uint32
	switch {
	case op <= 75:
		n = uint32(op)
	case op == 76 && len(script) >= 1:
		n = uint32(script[0])
		script = script[1:]
	case op == 77 && len(script) >= 2:
		n = uint32(binary.LittleEndian.Uint16(script))
		script = script[2:]
	case op == 78 && len(script) >= 4:
		n = binary.LittleEndian.Uint32(script)
		script = script[4:]
	default:
		return nil, nil, false
	}
	if uint64(n) > uint64(len(script)) {
		return nil, nil, false
	}
	return script[:n], script[n:], true
}

// Core selects the first unspendable output. A coinbase can include the NEVM
// payload after the witness commitment within that output.
func firstCorePayload(tx *wire.MsgTx) ([]byte, error) {
	for _, out := range tx.TxOut {
		s := out.PkScript
		if len(s) == 0 || len(s) <= 10000 && s[0] != 0x6a {
			continue
		}
		if s[0] != 0x6a {
			break
		}
		data, rest, ok := readPush(s[1:])
		if ok && len(data) >= 36 && bytes.HasPrefix(data, []byte{0xaa, 0x21, 0xa9, 0xed}) {
			data, rest, ok = readPush(rest)
		}
		if !ok || len(rest) != 0 {
			break
		}
		return data, nil
	}
	return nil, errors.New("missing Core transaction payload")
}

// Verify authenticates the PoDA declaration and coinbase commitments against
// the provided Core header. The caller must anchor CoreHash at a canonical
// paired height before accepting the indicated publication.
func (p *Publication) Verify(key []byte) (*PublishedProof, error) {
	if len(key) != 33 || key[0] != blake2sVersion || len(p.Siblings) < 2 || len(p.Siblings) > maxCoreTransactions || p.Index == 0 || uint64(p.Index) >= uint64(len(p.Siblings)) {
		return nil, errors.New("invalid Core publication shape")
	}
	if len(p.Header) != 160 {
		return nil, errors.New("invalid Core header length")
	}
	header, err := hex.DecodeString(p.Header)
	if err != nil || len(header) != 80 {
		return nil, errors.New("invalid Core committed header")
	}
	coreHash := chainhash.DoubleHashH(header)
	if coreHash.String() != p.BlockHash {
		return nil, errors.New("Core header hash mismatch")
	}
	tx, cb, commit, err := publicationTransactions(p.Transaction, p.Coinbase, key)
	if err != nil {
		return nil, err
	}
	leaves := make([]chainhash.Hash, len(p.Siblings))
	for i, h := range p.Siblings {
		if len(h) != 64 {
			return nil, errors.New("invalid Core transaction ID length")
		}
		if err := chainhash.Decode(&leaves[i], h); err != nil {
			return nil, err
		}
	}
	id := tx.TxHash()
	if leaves[p.Index] != id || leaves[0] != cb.TxHash() {
		return nil, errors.New("Core transaction or coinbase index mismatch")
	}
	root, err := coreMerkleRoot(leaves)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(root[:], header[36:68]) {
		return nil, errors.New("Core transaction root mismatch")
	}
	return pairedPublication(coreHash, id, commit), nil
}

func publicationTransactions(transaction, coinbase string, key []byte) (*wire.MsgTx, *wire.MsgTx, []byte, error) {
	tx, err := strippedTx(transaction)
	if err != nil {
		return nil, nil, nil, err
	}
	if tx.Version != 137 {
		return nil, nil, nil, errors.New("expected Core NEVM data transaction")
	}
	payload, err := firstCorePayload(tx)
	if err != nil || len(payload) != 34 || payload[0] != 33 || !bytes.Equal(payload[1:], key) {
		return nil, nil, nil, errors.New("Core transaction did not declare the requested Blake2s key")
	}
	cb, err := strippedTx(coinbase)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(cb.TxIn) != 1 || cb.TxIn[0].PreviousOutPoint.Hash != (chainhash.Hash{}) || cb.TxIn[0].PreviousOutPoint.Index != math.MaxUint32 {
		return nil, nil, nil, errors.New("invalid Core coinbase")
	}
	commit, err := firstCorePayload(cb)
	if err != nil {
		return nil, nil, nil, err
	}
	// Core reads the first NEVM tag and permits other commitments around it.
	tag := bytes.Index(commit, []byte("nevm"))
	if tag < 0 || len(commit)-tag < 100 {
		return nil, nil, nil, errors.New("invalid coinbase NEVM commitment")
	}
	commit = commit[tag : tag+100]
	return tx, cb, commit, nil
}

func pairedPublication(coreHash, id chainhash.Hash, commit []byte) *PublishedProof {
	return &PublishedProof{CoreHash: coreHash, TxID: id, NEVMHash: common.BytesToHash(commit[4:36]), TxRoot: common.BytesToHash(commit[36:68]), ReceiptRoot: common.BytesToHash(commit[68:100])}
}
