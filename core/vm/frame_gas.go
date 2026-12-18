// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Meter state growth separately from execution for NEVM Frames.
package vm

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

func (evm *EVM) coldAccountGas() uint64 {
	if evm.frame != nil {
		return 3000
	}
	return params.ColdAccountAccessCostEIP2929
}

// Frame pricing separates the execution surcharge for a clean write from
// ownership of newly occupied state. Dirty slots may be owned by earlier frames.
func gasFrameSStore(evm *EVM, contract *Contract, stack *Stack, mem *Memory, size uint64) (GasCosts, error) {
	const write = 10000
	const clearRefund = (write + params.ColdSloadCostEIP2929) * 4800 / 5000
	if evm.readOnly {
		// opSstore rejects the write before it can change slot ownership.
		return GasCosts{}, nil
	}
	if contract.Gas.ExecutionGas <= params.SstoreSentryGasEIP2200 {
		return GasCosts{}, ErrOutOfGas
	}
	access, err := gasSLoadEIP2929(evm, contract, stack, mem, size)
	if err != nil {
		return GasCosts{}, err
	}
	address := contract.Address()
	key, next := common.Hash(stack.peek().Bytes32()), common.Hash(stack.back(1).Bytes32())
	current, original := evm.StateDB.GetStateAndCommittedState(address, key)
	if current == next {
		return access, nil
	}

	if original == (common.Hash{}) && (current == (common.Hash{}) || next == (common.Hash{})) {
		if err := evm.frame.changeSlot(frameSlot{address, key}, current == (common.Hash{})); err != nil {
			return GasCosts{}, err
		}
	}
	if original != (common.Hash{}) {
		if current == (common.Hash{}) {
			// A system reservation can change state outside SSTORE. Clearing
			// such a slot does not necessarily grant an EVM refund.
			if evm.StateDB.GetRefund() < clearRefund {
				return GasCosts{}, ErrOutOfGas
			}
			evm.StateDB.SubRefund(clearRefund)
		} else if next == (common.Hash{}) {
			evm.StateDB.AddRefund(clearRefund)
		}
	}
	if current == original {
		access.ExecutionGas += write
	} else if next == original {
		evm.StateDB.AddRefund(write)
	}
	return access, nil
}

var (
	frameNativeToken   = common.HexToAddress("0xfffffffffffffffffffffffffffffffffffffffe")
	frameTransferTopic = crypto.Keccak256Hash([]byte("Transfer(address,address,uint256)"))
)

// Native transfer logs belong to the child call's journal. The fee reservation
// is not an EVM transfer and cannot produce one of these logs.
func (evm *EVM) frameTransfer(from, to common.Address, value *uint256.Int) {
	if evm.frame == nil || from == to || value.IsZero() {
		return
	}
	amount := value.Bytes32()
	evm.StateDB.AddLog(&types.Log{
		Address: frameNativeToken,
		Topics:  []common.Hash{frameTransferTopic, common.BytesToHash(from[:]), common.BytesToHash(to[:])},
		Data:    amount[:],
	})
}
