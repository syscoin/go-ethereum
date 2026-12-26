// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Verify SHRINCS claims only in the native PROOF frame path.
package vm

import (
	"crypto/sha256"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto/shrincs"
)

// SHRINCSProofAddress is reserved for SYSCOIN PROOF frames. The native
// verifier is not a general-purpose CALL precompile.
var SHRINCSProofAddress = common.Address{18: 1, 19: 2}

const (
	shrincsClaimSize       = 2 * common.HashLength
	shrincsSignatureOffset = shrincsClaimSize + shrincs.PublicKeySize
)

// SHRINCSProofGas returns the minimum signed execution limit, including
// the warm entry cost. The caller charges the full signed limit. As in
// zkSYS, pricing uses only the indicator; verification checks exact length.
func SHRINCSProofGas(input []byte) (uint64, bool) {
	if len(input) <= shrincsSignatureOffset {
		return 0, false
	}
	depth := 255 - input[shrincsSignatureOffset]
	switch {
	case depth == 0:
		return 80_100, true
	case depth <= 8:
		return 10_100, true
	default:
		return 20_100, true
	}
}

// VerifySHRINCSFrame checks key commitment || digest || public key || signature.
// Frame dispatch must validate the active chain, proof target and mode first.
func VerifySHRINCSFrame(input []byte, sigHash common.Hash, gasLimit uint64) bool {
	required, ok := SHRINCSProofGas(input)
	if !ok || gasLimit < required {
		return false
	}
	publicKey := input[shrincsClaimSize:shrincsSignatureOffset]
	if sha256.Sum256(publicKey) != common.Hash(input[:common.HashLength]) {
		return false
	}
	digest := common.Hash(input[common.HashLength:shrincsClaimSize])
	if digest == (common.Hash{}) {
		digest = sigHash
	}
	return shrincs.Verify(publicKey, digest[:], input[shrincsSignatureOffset:])
}
