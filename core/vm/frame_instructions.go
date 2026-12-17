// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Scope type-6 introspection and approval to an active NEVM transaction.
package vm

import (
	"math"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
)

// Keep the ordinary fork table immutable, including while a type-6 transaction
// executes concurrently with simulation or block import on another EVM.
func newFrameTable(base *JumpTable) *JumpTable {
	jt := copyJumpTable(base)
	jt[APPROVE] = &operation{execute: opApprove, dynamicGas: gasReturn, memorySize: memoryReturn, minStack: minStack(3, 0), maxStack: maxStack(3, 0)}
	jt[TXPARAM] = &operation{execute: opTxParam, constantGas: GasQuickStep, minStack: minStack(1, 1), maxStack: maxStack(1, 1)}
	jt[FRAMEDATALOAD] = &operation{execute: opFrameDataLoad, constantGas: GasFastestStep, minStack: minStack(2, 1), maxStack: maxStack(2, 1)}
	jt[FRAMEDATACOPY] = &operation{execute: opFrameDataCopy, constantGas: GasFastestStep, dynamicGas: gasCallDataCopy, memorySize: memoryCallDataCopy, minStack: minStack(4, 0), maxStack: maxStack(4, 0)}
	jt[FRAMEPARAM] = &operation{execute: opFrameParam, constantGas: GasQuickStep, minStack: minStack(2, 1), maxStack: maxStack(2, 1)}
	jt[HASCLAIM] = &operation{execute: opHasClaim, constantGas: GasFastestStep, minStack: minStack(3, 1), maxStack: maxStack(3, 1)}
	jt[ORIGIN].execute = opFrameOrigin
	jt[TLOAD].execute = opFrameTload
	jt[TSTORE].execute = opFrameTstore
	jt[SSTORE].dynamicGas = gasFrameSStore
	jt[CREATE].constantGas = 12000
	jt[CREATE2].constantGas = 12000
	jt[EXTCODESIZE].constantGas += 100
	jt[EXTCODECOPY].constantGas += 100
	return jt
}

func opFrameOrigin(_ *uint64, in *EVM, s *ScopeContext) ([]byte, error) {
	s.Stack.get().SetBytes(in.frame.origin[:])
	return nil, nil
}

func opFrameTload(_ *uint64, in *EVM, s *ScopeContext) ([]byte, error) {
	loc := s.Stack.peek()
	v := in.frame.transient[frameSlot{s.Contract.Address(), loc.Bytes32()}]
	loc.SetBytes(v[:])
	return nil, nil
}

func opFrameTstore(_ *uint64, in *EVM, s *ScopeContext) ([]byte, error) {
	if in.readOnly {
		return nil, ErrWriteProtection
	}
	key, value := s.Stack.pop(), s.Stack.pop()
	slot := frameSlot{s.Contract.Address(), key.Bytes32()}
	c := in.frame
	if c.transient == nil {
		c.transient = make(map[frameSlot]common.Hash)
	}
	c.transientJournal = append(c.transientJournal, frameTransientChange{slot, c.transient[slot]})
	c.transient[slot] = value.Bytes32()
	return nil, nil
}

func opApprove(pc *uint64, in *EVM, s *ScopeContext) ([]byte, error) {
	// APPROVE terminates like RETURN even in a static verifier. An invalid
	// scope is a revert with empty data, after memory expansion is paid.
	out, stop := opReturn(pc, in, s)
	scope := s.Stack.pop()
	if !scope.IsUint64() || scope.Uint64() > math.MaxUint8 {
		return nil, ErrExecutionReverted
	}
	if err := in.frame.approve(s.Contract.Address(), uint8(scope.Uint64())); err != nil {
		return nil, err
	}
	return out, stop
}

func opTxParam(_ *uint64, in *EVM, s *ScopeContext) ([]byte, error) {
	c := in.frame
	p := s.Stack.peek()
	if !p.IsUint64() {
		return nil, &ErrInvalidOpCode{opcode: TXPARAM}
	}
	switch p.Uint64() {
	case 0:
		p.SetUint64(types.FrameTxType)
	case 1:
		p.SetUint64(c.tx.Nonce)
	case 2:
		p.SetBytes(c.tx.Sender[:])
	case 3:
		if c.tx.Tip == nil {
			p.Clear()
		} else {
			p.SetFromBig(c.tx.Tip)
		}
	case 4:
		if c.tx.MaxFee == nil {
			p.Clear()
		} else {
			p.SetFromBig(c.tx.MaxFee)
		}
	case 7:
		p.Clear() // NEVM type-6 does not carry blobs.
	case 8:
		p.SetBytes(c.signingHash[:])
	case 9:
		p.SetUint64(uint64(len(c.tx.Frames)))
	case 10:
		p.SetUint64(uint64(c.current))
	case 11:
		p.SetUint64(c.StateGasLeft)
	default:
		return nil, &ErrInvalidOpCode{opcode: TXPARAM}
	}
	return nil, nil
}

func opFrameParam(_ *uint64, in *EVM, s *ScopeContext) ([]byte, error) {
	c := in.frame
	index := s.Stack.pop()
	p := s.Stack.peek()
	if !index.IsUint64() || index.Uint64() >= uint64(len(c.tx.Frames)) || !p.IsUint64() {
		return nil, &ErrInvalidOpCode{opcode: FRAMEPARAM}
	}
	i := int(index.Uint64())
	f := &c.tx.Frames[i]
	switch p.Uint64() {
	case 0:
		p.SetBytes(c.target(i).Bytes())
	case 1:
		p.SetUint64(f.ExecutionGas)
	case 2:
		p.SetUint64(uint64(f.Mode))
	case 3:
		p.SetUint64(uint64(f.Flags))
	case 4:
		p.SetUint64(uint64(len(f.Data)))
	case 5, 10, 11:
		if i >= c.current {
			return nil, &ErrInvalidOpCode{opcode: FRAMEPARAM}
		}
		switch p.Uint64() {
		case 5:
			p.SetUint64(uint64(c.Status[i].Status))
		case 10:
			p.SetUint64(c.Status[i].Execution)
		case 11:
			p.SetUint64(c.NetState(i))
		}
	case 6:
		p.SetUint64(uint64(f.Flags & 3))
	case 7:
		p.SetUint64(uint64((f.Flags >> 2) & 1))
	case 8:
		if f.Value == nil {
			p.Clear()
		} else {
			p.SetFromBig(f.Value)
		}
	case 9:
		p.SetUint64(f.StateGas)
	default:
		return nil, &ErrInvalidOpCode{opcode: FRAMEPARAM}
	}
	return nil, nil
}

func (c *FrameContext) visibleData(index *uint256.Int) ([]byte, bool) {
	if !index.IsUint64() || index.Uint64() >= uint64(len(c.tx.Frames)) {
		return nil, false
	}
	f := &c.tx.Frames[index.Uint64()]
	return f.Data, f.Mode != types.FrameModeProof && c.mode() != types.FrameModeProof
}

func opFrameDataLoad(_ *uint64, in *EVM, s *ScopeContext) ([]byte, error) {
	offset := s.Stack.pop()
	index := s.Stack.peek()
	data, ok := in.frame.visibleData(index)
	if !ok {
		return nil, &ErrInvalidOpCode{opcode: FRAMEDATALOAD}
	}
	if offset.IsUint64() {
		index.SetBytes(getData(data, offset.Uint64(), 32))
	} else {
		index.Clear()
	}
	return nil, nil
}

func opFrameDataCopy(_ *uint64, in *EVM, s *ScopeContext) ([]byte, error) {
	dst, src, size, index := s.Stack.pop(), s.Stack.pop(), s.Stack.pop(), s.Stack.pop()
	data, ok := in.frame.visibleData(&index)
	// The index must be visible even for a zero-byte copy.
	if !ok {
		return nil, &ErrInvalidOpCode{opcode: FRAMEDATACOPY}
	}
	offset, overflow := src.Uint64WithOverflow()
	if overflow {
		offset = math.MaxUint64
	}
	s.Memory.Set(dst.Uint64(), size.Uint64(), getData(data, offset, size.Uint64()))
	return nil, nil
}

func opHasClaim(_ *uint64, in *EVM, s *ScopeContext) ([]byte, error) {
	verifier, key := s.Stack.pop(), s.Stack.pop()
	msg := s.Stack.peek()
	c := in.frame
	claim := FrameClaim{verifier.Bytes32(), key.Bytes32(), msg.Bytes32()}
	if c.Claims[claim] {
		// SYSCOIN: a lookup by another contract or in another verifier cannot
		// authorize a native vault deposit on the sender's behalf.
		if c.mode() == types.FrameModeVerify && !c.SenderApproved && c.tx.Frames[c.current].Flags&types.FrameApproveExecution != 0 &&
			c.target(c.current) == c.tx.Sender && s.Contract.Address() == c.tx.Sender &&
			claim.Verifier == common.BytesToHash(SHRINCSProofAddress[:]) && claim.Message == c.signingHash {
			c.nativeApproval = true
		}
		msg.SetOne()
	} else {
		msg.Clear()
	}
	return nil, nil
}

// New opcodes and system contracts must opt in to the pure proof environment.
func pureFrameOp(op OpCode) bool {
	return op <= 0x0b || op >= 0x10 && op <= 0x1e || op == 0x20 ||
		op >= 0x34 && op <= 0x39 || op >= 0x3d && op <= 0x3e ||
		op >= 0x50 && op <= 0x53 || op >= 0x56 && op <= 0x5b ||
		op >= 0x5e && op <= 0x9f || op == RETURN || op == STATICCALL || op == REVERT
}

func (evm *EVM) pureFramePrecompile(target *uint256.Int) bool {
	addr := common.Address(target.Bytes20())
	if addr.Cmp(common.Address{19: 1}) < 0 || (addr.Cmp(common.Address{19: 0x11}) > 0 && addr != (common.Address{18: 1})) {
		return false
	}
	_, ok := evm.precompile(addr)
	return ok
}
