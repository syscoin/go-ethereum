// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Keep type-6 authorization and storage credits in the EVM rollback boundary.
package vm

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

// FrameStatus records work before credits for slots released by later frames.
type FrameStatus struct {
	Status           uint8
	Execution, State uint64
}

// FrameClaim keeps all three words. In particular Verifier is not an address.
type FrameClaim struct {
	Verifier, Key, Message common.Hash
}

// FrameContext is local to a single validated type-6 transaction. The transaction
// driver owns the input, proof results, receipt statuses and fee reservation.
// Nested EVM calls can roll back authority and slot ownership independently.
type FrameContext struct {
	tx             *types.FrameTx
	signingHash    common.Hash
	current        int
	origin         common.Address
	SenderApproved bool
	nativeApproval bool // SYSCOIN: transaction-bound claim checked by the approving sender.
	Payer          *common.Address
	StateGasLeft   uint64
	Status         []FrameStatus
	Claims         map[FrameClaim]bool
	// OnPay must apply the sender nonce and payment to the same StateDB
	// journal as the call. It may debit StateGasLeft for the reservation.
	OnPay func(payer common.Address) error

	owners           map[frameSlot]int
	credits          []uint64
	journal          []frameChange
	transient        map[frameSlot]common.Hash
	transientJournal []frameTransientChange
}

type frameSlot struct {
	address common.Address
	key     common.Hash
}

type frameChange struct {
	slot     frameSlot
	owner    int // -1 for allocation
	credited bool
}

type frameTransientChange struct {
	slot     frameSlot
	previous common.Hash
}

// NewFrameContext takes ownership of a validated, detached FrameTx.
func NewFrameContext(tx *types.FrameTx, signingHash common.Hash) *FrameContext {
	return &FrameContext{
		tx: tx, signingHash: signingHash,
		Status: make([]FrameStatus, len(tx.Frames)), Claims: make(map[FrameClaim]bool),
		owners: make(map[frameSlot]int), credits: make([]uint64, len(tx.Frames)),
	}
}

// Begin selects a frame and returns the caller to use for its top-level call.
// Transient storage is shared by child calls but never by different frames.
func (c *FrameContext) Begin(index int) common.Address {
	f := &c.tx.Frames[index]
	if !c.SenderApproved {
		c.nativeApproval = false
	}
	c.current = index
	c.StateGasLeft = f.StateGas
	c.transient = nil
	c.transientJournal = nil
	c.origin = common.Address{19: 0xaa}
	if f.Mode == types.FrameModeSender {
		c.origin = c.tx.Sender
	}
	return c.origin
}

func (c *FrameContext) target(index int) common.Address {
	if target := c.tx.Frames[index].Target; target != nil {
		return *target
	}
	return c.tx.Sender
}

func (c *FrameContext) mode() uint8 { return c.tx.Frames[c.current].Mode }

func (c *FrameContext) approve(address common.Address, scope uint8) error {
	f := &c.tx.Frames[c.current]
	execute := scope&types.FrameApproveExecution != 0
	pay := scope&types.FrameApprovePayment != 0
	allowed := f.Flags & (types.FrameApproveExecution | types.FrameApprovePayment)
	if f.Mode == types.FrameModeProof || c.target(c.current) != address || scope == 0 || scope&^allowed != 0 {
		return ErrExecutionReverted
	}
	if execute && (c.SenderApproved || c.tx.Sender != address) {
		return ErrExecutionReverted
	}
	if pay {
		if c.Payer != nil || (!execute && !c.SenderApproved) || c.OnPay == nil {
			return ErrExecutionReverted
		}
		if err := c.OnPay(address); err != nil {
			return err
		}
		c.Payer = &address
	}
	if execute {
		c.SenderApproved = true
	}
	return nil
}

// FrameSnapshot accompanies the StateDB snapshot. Receipt and proof sequencing
// are managed at the transaction boundary and never advanced by a child call.
type FrameSnapshot struct {
	senderApproved, nativeApproval   bool
	payer                            *common.Address
	stateGasLeft                     uint64
	journal, transientJournal, frame int
}

func (c *FrameContext) Snapshot() FrameSnapshot {
	if c == nil {
		return FrameSnapshot{}
	}
	return FrameSnapshot{
		senderApproved: c.SenderApproved, nativeApproval: c.nativeApproval, payer: c.Payer, stateGasLeft: c.StateGasLeft,
		journal: len(c.journal), transientJournal: len(c.transientJournal), frame: c.current,
	}
}

func (c *FrameContext) Revert(s FrameSnapshot) {
	if c == nil {
		return
	}
	c.nativeApproval = s.nativeApproval
	c.SenderApproved, c.Payer, c.StateGasLeft = s.senderApproved, s.payer, s.stateGasLeft
	for len(c.journal) > s.journal {
		last := len(c.journal) - 1
		change := c.journal[last]
		c.journal = c.journal[:last]
		if change.owner < 0 {
			delete(c.owners, change.slot)
		} else {
			c.owners[change.slot] = change.owner
			if change.credited {
				c.credits[change.owner] -= frameSlotStateGas
			}
		}
	}
	if s.frame != c.current {
		// Atomic group rollback never resumes execution in a prior frame.
		c.transient = nil
		c.transientJournal = nil
		return
	}
	for len(c.transientJournal) > s.transientJournal {
		last := len(c.transientJournal) - 1
		change := c.transientJournal[last]
		c.transientJournal = c.transientJournal[:last]
		c.transient[change.slot] = change.previous
	}
}

// NetState applies later releases only to the frame that paid for the slot.
func (c *FrameContext) NetState(index int) uint64 {
	return c.Status[index].State - c.credits[index]
}

const (
	frameSlotStateGas = 64 * 1530
	// FrameNewAccountStateGas also applies to a new account during approval.
	FrameNewAccountStateGas = 120 * 1530
)

func (c *FrameContext) useStateGas(amount uint64) bool {
	if amount > c.StateGasLeft {
		return false
	}
	c.StateGasLeft -= amount
	return true
}

func (c *FrameContext) changeSlot(slot frameSlot, allocate bool) error {
	owner, exists := c.owners[slot]
	if allocate {
		if exists || !c.useStateGas(frameSlotStateGas) {
			return ErrOutOfGas
		}
		c.owners[slot] = c.current
		c.journal = append(c.journal, frameChange{slot, -1, false})
	} else {
		if !exists {
			return ErrOutOfGas
		}
		delete(c.owners, slot)
		if owner == c.current {
			c.StateGasLeft += frameSlotStateGas
		} else {
			c.credits[owner] += frameSlotStateGas
		}
		c.journal = append(c.journal, frameChange{slot, owner, owner != c.current})
	}
	return nil
}

// SetFrameContext enables the type-6 instruction table only for an active
// NEVM fork and a validated frame transaction. SetTxContext also clears it.
func (evm *EVM) SetFrameContext(c *FrameContext) {
	evm.frame = nil
	if evm.chainRules.IsNEVMFrames && c != nil {
		if evm.frameTable == nil {
			evm.frameTable = newFrameTable(evm.table)
		}
		evm.frame = c
	}
}

// FramePrecompile resolves against the EVM's selected set, including overrides.
func (evm *EVM) FramePrecompile(address common.Address) (PrecompiledContract, bool) {
	if evm.frame == nil {
		return nil, false
	}
	return evm.precompile(address)
}
