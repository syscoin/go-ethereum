// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package core

import (
	"bytes"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto/podaproof"
)

func (hc *HeaderChain) ReadPrivateProof(key [33]byte) ([]byte, error) {
	return podaproof.Archive(hc.privateProofArchive).Read(key)
}

func (bc *BlockChain) ReadPrivateProof(key [33]byte) ([]byte, error) {
	return bc.hc.ReadPrivateProof(key)
}

func privateProofPairFn(block *types.Header, chain ChainContext, ancestor vm.GetHashFunc) func(*podaproof.Reference) (bool, error) {
	return func(ref *podaproof.Reference) (bool, error) {
		height := block.Number.Uint64()
		if ref.Height == 0 || ref.Height >= height || height-ref.Height > podaproof.MaxPublicationDistance {
			return false, nil
		}
		expected := ancestor(ref.Height)
		if expected == (common.Hash{}) {
			return false, fmt.Errorf("%w: ancestor %d", podaproof.ErrUnavailable, ref.Height)
		}
		p := ref.Publication
		if expected != p.NEVMHash {
			return false, nil
		}
		header := chain.GetHeader(expected, ref.Height)
		if header == nil || header.Hash() != expected || header.Number.Uint64() != ref.Height {
			return false, fmt.Errorf("%w: paired NEVM header %d", podaproof.ErrUnavailable, ref.Height)
		}
		if header.TxHash != p.TxRoot || header.ReceiptHash != p.ReceiptRoot {
			return false, nil
		}
		coreHash := chain.ReadSYSHash(ref.Height)
		if len(coreHash) != 32 {
			return false, fmt.Errorf("%w: Core pair for NEVM height %d", podaproof.ErrUnavailable, ref.Height)
		}
		return bytes.Equal(coreHash, p.CoreHash[:]), nil
	}
}

// Invalid declarations expose no wire. A valid publication with missing bytes
// leaves execution undecidable and can be retried after the archive is restored.
func preparePrivateProof(evm *vm.EVM, input []byte) error {
	r, err := podaproof.DecodeReference(input)
	if err != nil {
		return nil
	}
	if evm.Context.PrivateProofPair == nil {
		return podaproof.ErrUnavailable
	}
	ok, err := evm.Context.PrivateProofPair(r)
	if err != nil || !ok {
		return err
	}
	if evm.Context.PrivateProofRead == nil {
		return podaproof.ErrUnavailable
	}
	blob, err := evm.Context.PrivateProofRead(r.Key)
	if err != nil {
		return fmt.Errorf("%w: content %x: %w", podaproof.ErrUnavailable, r.Key, err)
	}
	wire, err := podaproof.Open(blob, r.Key[:])
	if err == nil {
		evm.PrivateProofKey = common.BytesToHash(r.Key[1:])
		evm.PrivateProofWire = wire
	}
	return nil
}
