// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: NEVM precompiles depend on the block's paired Core metadata.
package vm

import (
	"encoding/binary"
	"errors"
	"maps"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/params"
)

// These contracts deliberately do not implement CacheablePrecompile. Two blocks
// can return different results for identical input, including on a branch switch.
type syscoinNative interface {
	RequiredGas([]byte) uint64
	run([]byte, *BlockContext) ([]byte, error)
}

type syscoinPrecompile struct {
	syscoinNative
	name string
	ctx  *BlockContext
}

func (p *syscoinPrecompile) Name() string { return p.name }

func (p *syscoinPrecompile) Run(input []byte) ([]byte, error) {
	if p.ctx == nil {
		return nil, errors.New("missing Syscoin block context")
	}
	return p.run(input, p.ctx)
}

// The inherited precompile schedules match #51 exactly. In particular, Nexus
// enables KZG/BLS but does not activate Prague execution or Osaka ModExp pricing.
var (
	PrecompiledContractsRollux       = maps.Clone(PrecompiledContractsBerlin)
	PrecompiledContractsNexus        = maps.Clone(PrecompiledContractsPrague)
	precompiledContractsProofReceipt PrecompiledContracts

	PrecompiledAddressesSyscoin      []common.Address
	PrecompiledAddressesRollux       []common.Address
	PrecompiledAddressesNexus        []common.Address
	precompiledAddressesProofReceipt []common.Address
	// SYSCOIN: the vault view and proof receipt activate independently.
	precompiledContractsFrames, precompiledContractsFramesReceipt PrecompiledContracts
	precompiledAddressesFrames, precompiledAddressesFramesReceipt []common.Address
)

func init() {
	da := &syscoinPrecompile{syscoinNative: &datahash{}, name: "DATAHASH"}
	PrecompiledContractsRollux[common.BytesToAddress([]byte{0x63})] = da
	PrecompiledContractsNexus[common.BytesToAddress([]byte{0x61})] = &syscoinPrecompile{syscoinNative: &sysblockhash{}, name: "SYSBLOCKHASH"}
	PrecompiledContractsNexus[common.BytesToAddress([]byte{0x62})] = &syscoinPrecompile{syscoinNative: &nevmaddress{}, name: "NEVMADDRESS"}
	PrecompiledContractsNexus[common.BytesToAddress([]byte{0x63})] = da
	PrecompiledContractsNexus[common.BytesToAddress([]byte{0x64})] = &syscoinPrecompile{syscoinNative: &btccheckpointindex{}, name: "BTCCHECKPOINTINDEX"}
	PrecompiledContractsNexus[common.BytesToAddress([]byte{0x65})] = &syscoinPrecompile{syscoinNative: &btclastcheckpointindex{}, name: "BTCLASTCHECKPOINTINDEX"}
	PrecompiledContractsNexus[common.BytesToAddress([]byte{0x66})] = &syscoinPrecompile{syscoinNative: &btccheckpointhashbyindex{}, name: "BTCCHECKPOINTHASHBYINDEX"}
	precompiledContractsProofReceipt = maps.Clone(PrecompiledContractsNexus)
	precompiledContractsProofReceipt[common.BytesToAddress([]byte{0x67})] = &syscoinPrecompile{syscoinNative: &proofReceipt{}, name: "PROOFRECEIPT"}

	PrecompiledAddressesRollux = slices.Collect(maps.Keys(PrecompiledContractsRollux))
	PrecompiledAddressesNexus = slices.Collect(maps.Keys(PrecompiledContractsNexus))
	precompiledAddressesProofReceipt = slices.Collect(maps.Keys(precompiledContractsProofReceipt))
	// SYSCOIN: include the vault view in both fork-specific warm sets.
	precompiledContractsFrames, precompiledAddressesFrames = withFrameDeposit(PrecompiledContractsNexus)
	precompiledContractsFramesReceipt, precompiledAddressesFramesReceipt = withFrameDeposit(precompiledContractsProofReceipt)
}

// SYSCOIN: mutate only a private copy, preserving historical Nexus execution.
func withFrameDeposit(base PrecompiledContracts) (PrecompiledContracts, []common.Address) {
	contracts := maps.Clone(base)
	contracts[frameDepositAddress] = frameDeposit{}
	return contracts, slices.Collect(maps.Keys(contracts))
}

var (
	errDataHashInvalidInputLength           = errors.New("invalid version hash length")
	errNEVMAddressInvalidInputLength        = errors.New("invalid version hash length")
	errReadSYSHashInvalidInputLength        = errors.New("invalid input number")
	errBTCCheckpointInvalidInputLength      = errors.New("invalid input hash")
	errBTCCheckpointIndexInvalidInputLength = errors.New("invalid input index")
	errBTCCheckpointBatchTooLarge           = errors.New("batch too large")
)

// SYSCOIN datahash implements DA precompile.
type datahash struct{}

// RequiredGas returns the gas required to execute the pre-compiled contract.
func (c *datahash) RequiredGas(input []byte) uint64 {
	return params.SYSDataHashGas
}

func (c *datahash) run(input []byte, ctx *BlockContext) ([]byte, error) {
	if len(input) != 32 {
		return nil, errDataHashInvalidInputLength
	}

	if ctx.ReadDataHash == nil {
		return nil, errors.New("data index unavailable")
	}
	return ctx.ReadDataHash(common.BytesToHash(input)), nil
}

// receipt(bytes32) echoes the digest only for a Core-verified proof. An
// ordinary DA commitment with identical bytes has a distinct database key.
type proofReceipt struct{}

func (*proofReceipt) RequiredGas([]byte) uint64 { return params.SYSDataHashGas }

func (*proofReceipt) run(input []byte, ctx *BlockContext) ([]byte, error) {
	if len(input) != 4+common.HashLength || binary.BigEndian.Uint32(input) != 0x198a27aa {
		return nil, errors.New("invalid receipt(bytes32) call")
	}
	if ctx.ReadProofHash == nil {
		return nil, errors.New("proof index unavailable")
	}
	hash := ctx.ReadProofHash(common.Hash(input[4:]))
	if len(hash) == 0 {
		return make([]byte, common.HashLength), nil
	}
	return hash, nil
}

type sysblockhash struct{}

// RequiredGas returns the gas required to execute the pre-compiled contract.
func (c *sysblockhash) RequiredGas(input []byte) uint64 {
	return params.SYSBlockHashGas
}

func (c *sysblockhash) run(input []byte, ctx *BlockContext) ([]byte, error) {
	if len(input) != 8 {
		return nil, errReadSYSHashInvalidInputLength
	}
	inputUint64 := binary.BigEndian.Uint64(input)
	var upper, lower uint64
	upper = ctx.BlockNumber.Uint64()
	if upper < 50001 {
		lower = 0
	} else {
		lower = upper - 50000
	}
	if inputUint64 >= lower && inputUint64 < upper {
		if ctx.ReadSYSHash == nil {
			return nil, errors.New("Syscoin block hash unavailable")
		}
		return ctx.ReadSYSHash(inputUint64), nil
	} else {
		return []byte{}, nil
	}
}

// btccheckpointindex returns checkpoint indices for one or more BTC hashes (0 if not checkpointed).
//
// Input:  32*k bytes, concatenation of k btc hashes (bytes32 each).
// Output: 32*k bytes, concatenation of k ABI-words where each word contains uint64 index (right-aligned).
type btccheckpointindex struct{}

func (c *btccheckpointindex) RequiredGas(input []byte) uint64 {
	// Batch pricing: base + per-item.
	k := len(input) / 32
	if k == 0 || len(input)%32 != 0 {
		return 0
	}
	if k > btcCheckpointBatchMaxItems {
		return 0
	}
	return params.BTCCheckpointBatchBaseGas + uint64(k)*params.BTCCheckpointBatchPerItemGas
}

func (c *btccheckpointindex) run(input []byte, ctx *BlockContext) ([]byte, error) {
	if len(input) == 0 || len(input)%32 != 0 {
		return nil, errBTCCheckpointInvalidInputLength
	}
	k := len(input) / 32
	if k > btcCheckpointBatchMaxItems {
		return nil, errBTCCheckpointBatchTooLarge
	}
	out := make([]byte, 32*k)
	if ctx.BTCCheckpointIndex == nil {
		return out, nil
	}
	for i := 0; i < k; i++ {
		off := i * 32
		idx := ctx.BTCCheckpointIndex(common.BytesToHash(input[off : off+32]))
		binary.BigEndian.PutUint64(out[off+24:off+32], idx)
	}
	return out, nil
}

// btclastcheckpointindex returns the latest checkpoint index (uint64).
// Output is uint64 big endian, left-padded to 32 bytes.
type btclastcheckpointindex struct{}

func (c *btclastcheckpointindex) RequiredGas(input []byte) uint64 {
	return params.BTCCheckpointLastIndexGas
}

func (c *btclastcheckpointindex) run(input []byte, ctx *BlockContext) ([]byte, error) {
	if len(input) != 0 {
		return nil, errBTCCheckpointIndexInvalidInputLength
	}
	out := make([]byte, 32)
	if ctx.BTCCheckpointLastIndex == nil {
		return out, nil
	}
	idx := ctx.BTCCheckpointLastIndex()
	binary.BigEndian.PutUint64(out[24:], idx)
	return out, nil
}

// btccheckpointhashbyindex returns checkpoint hashes for one or more indices.
//
// Input:  8*k bytes, concatenation of k indices (uint64 big endian each).
// Output: 32*k bytes, concatenation of k hashes (bytes32 each). Missing -> zero-hash.
type btccheckpointhashbyindex struct{}

func (c *btccheckpointhashbyindex) RequiredGas(input []byte) uint64 {
	// Batch pricing: base + per-item.
	k := len(input) / 8
	if k == 0 || len(input)%8 != 0 {
		return 0
	}
	if k > btcCheckpointBatchMaxItems {
		return 0
	}
	return params.BTCCheckpointBatchBaseGas + uint64(k)*params.BTCCheckpointBatchPerItemGas
}

func (c *btccheckpointhashbyindex) run(input []byte, ctx *BlockContext) ([]byte, error) {
	if len(input) == 0 || len(input)%8 != 0 {
		return nil, errBTCCheckpointIndexInvalidInputLength
	}
	k := len(input) / 8
	if k > btcCheckpointBatchMaxItems {
		return nil, errBTCCheckpointBatchTooLarge
	}
	out := make([]byte, 32*k)
	if ctx.BTCCheckpointHashByIndex == nil {
		return out, nil
	}
	for i := 0; i < k; i++ {
		inOff := i * 8
		outOff := i * 32
		idx := binary.BigEndian.Uint64(input[inOff : inOff+8])
		hashBytes := ctx.BTCCheckpointHashByIndex(idx)
		if len(hashBytes) == 32 {
			copy(out[outOff:outOff+32], hashBytes)
		}
	}
	return out, nil
}

// SYSCOIN: bounded batch size for BTC checkpoint precompiles.
const btcCheckpointBatchMaxItems = 100

type nevmaddress struct{}

// RequiredGas returns the gas required to execute the pre-compiled contract.
func (c *nevmaddress) RequiredGas(input []byte) uint64 {
	return params.NEVMAddressGas
}

func (c *nevmaddress) run(input []byte, ctx *BlockContext) ([]byte, error) {
	if len(input) != 20 {
		return nil, errNEVMAddressInvalidInputLength
	}
	if ctx.GetNEVMAddress == nil {
		return nil, errors.New("NEVM address index unavailable")
	}
	return common.LeftPadBytes(ctx.GetNEVMAddress(common.BytesToAddress(input)), 32), nil
}
