// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Bind the vault authorization view to an approved direct Frame call.
package vm

import (
	"bytes"
	"encoding/binary"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

var frameDepositAddress = common.Address{19: 0x68}

const frameDepositSize = 4 + 4*common.HashLength

// frameDeposit attests only the current transaction's authenticated invocation.
// It does not infer authority from tx.origin or a supplied contract address.
type frameDeposit struct {
	parent *Contract
	evm    *EVM
}

func (frameDeposit) Name() string { return "FRAMEDEPOSIT" }

// Request and calldata sizes are fixed and the envelope has at most 64 frames.
func (frameDeposit) RequiredGas([]byte) uint64 { return 500 }

func (c *Contract) delegatesFrameDeposit(input []byte) bool {
	return c.frameVaultEntry && len(input) == frameDepositSize && bytes.Equal(input, c.Input)
}

func (p frameDeposit) Run(input []byte) ([]byte, error) {
	result := make([]byte, common.HashLength)
	if len(input) == 4*common.HashLength && p.parent != nil && p.parent.frameVaultEntry && p.evm != nil &&
		p.evm.matchesFrameDeposit(p.parent, input) {
		result[31] = 1
	}
	return result, nil
}

func (evm *EVM) matchesFrameDeposit(parent *Contract, request []byte) bool {
	c := evm.frame
	if !evm.chainRules.IsNEVMFrames || c == nil || !c.SenderApproved || !c.nativeApproval || c.Payer == nil || c.mode() != types.FrameModeSender ||
		!evm.chainConfig.IsVaultMigration(evm.Context.BlockNumber) {
		return false
	}
	vault := evm.chainConfig.VaultManagerV2
	if vault == (common.Address{}) || c.target(c.current) != vault || parent.Address() != vault || parent.Caller() != c.tx.Sender {
		return false
	}

	// Core has a single replay key for all frames. Count even failed, future
	// and implicit-target frames, without requiring unrelated calls to succeed.
	for i := range c.tx.Frames {
		if i != c.current && c.target(i) == vault {
			return false
		}
	}

	frame := &c.tx.Frames[c.current]
	calldata := frame.Data
	if len(calldata) != frameDepositSize || !bytes.Equal(parent.Input, calldata) || frame.Value == nil ||
		parent.Value().ToBig().Cmp(frame.Value) != 0 {
		return false
	}
	value := parent.Value().Bytes32()
	// SYSCOIN: the vault maps token units to the registered asset. A token
	// deposit never credits native value, and native SYS has no token ID.
	amount := common.Hash(calldata[4:36])
	asset := common.Hash(calldata[36:68])
	if binary.BigEndian.Uint32(calldata) != 0xbb456cb8 || amount == (common.Hash{}) ||
		common.Hash(calldata[100:]) == (common.Hash{}) || [12]byte(asset[:12]) != ([12]byte{}) {
		return false
	}
	if asset == (common.Hash{}) {
		if amount != value || common.Hash(calldata[68:100]) != (common.Hash{}) {
			return false
		}
	} else if !parent.Value().IsZero() {
		return false
	}

	// Compare complete ABI words, including the high padding of both addresses.
	return common.Hash(request[:32]) == common.BytesToHash(c.tx.Sender[:]) &&
		common.Hash(request[32:64]) == common.BytesToHash(vault[:]) &&
		common.Hash(request[64:96]) == value &&
		common.Hash(request[96:]) == crypto.Keccak256Hash(calldata)
}
