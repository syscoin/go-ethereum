// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package legacypool

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
)

// Observe the actual EVM code lookup instead of depending on a wall-clock
// timeout or a costly contract. The parent data is the framePoolFixture state.
type approvalReader struct {
	state.Reader
	sender common.Address
	code   []byte
	onRead func()
}

func (r *approvalReader) Account(addr common.Address) (*types.StateAccount, error) {
	if addr == r.sender {
		return &types.StateAccount{Nonce: 1, Balance: uint256.NewInt(1e12), CodeHash: crypto.Keccak256(r.code), Root: types.EmptyRootHash}, nil
	}
	return r.Reader.Account(addr)
}

func (r *approvalReader) Code(addr common.Address, hash common.Hash) []byte {
	if addr == r.sender {
		r.onRead()
		return r.code
	}
	return r.Reader.Code(addr, hash)
}

func (r *approvalReader) CodeSize(addr common.Address, hash common.Hash) int {
	if addr == r.sender {
		return len(r.code)
	}
	return r.Reader.CodeSize(addr, hash)
}

type approvalChain struct {
	BlockChain
	reader *approvalReader
}

func (c *approvalChain) StateAt(root common.Hash, number *big.Int, timestamp uint64) (*state.StateDB, error) {
	return state.NewWithReader(types.EmptyRootHash, state.NewDatabaseForTesting(), c.reader)
}

func TestNEVMFramePoolApprovalOutsideLock(t *testing.T) {
	for _, valid := range []bool{true, false} {
		pool, _, f := framePoolFixture(t, big.NewInt(1000000))
		tx := types.NewTx(f)
		code := pool.currentState.GetCode(f.Sender)
		if !valid {
			code = []byte{0}
		}
		reads := 0
		reader := &approvalReader{pool.currentState.Reader(), f.Sender, code, func() {
			reads++
			if !pool.mu.TryRLock() {
				t.Error("pool readers blocked during Frame validation")
				return
			}
			pool.mu.RUnlock()
		}}
		pool.chain = &approvalChain{pool.chain, reader}
		err := pool.addRemoteSync(tx)
		if reads == 0 || (err == nil) != valid || pool.Has(tx.Hash()) != valid {
			t.Fatalf("valid=%v reads=%d error=%v admitted=%v", valid, reads, err, pool.Has(tx.Hash()))
		}
	}
}

func TestNEVMFramePoolBatchBoundToParentAndTransaction(t *testing.T) {
	pool, h, f := framePoolFixture(t, big.NewInt(1000000))
	tx := types.NewTx(f)
	errs := make([]error, 1)
	batch := pool.approveFrames([]*types.Transaction{tx}, errs)
	if errs[0] != nil {
		t.Fatal(errs[0])
	}
	pool.mu.Lock()
	_, err := pool.addChecked(types.NewTx(f), batch)
	pool.mu.Unlock()
	if !errors.Is(err, errFrameHeadChanged) {
		t.Fatalf("approval reused for different envelope: %v", err)
	}
	next := types.CopyHeader(h)
	next.Number, next.ParentHash = new(big.Int).Add(h.Number, common.Big1), h.Hash()
	pool.Reset(h, next)
	pool.mu.Lock()
	_, err = pool.addChecked(tx, batch)
	pool.mu.Unlock()
	if !errors.Is(err, errFrameHeadChanged) || pool.Has(tx.Hash()) {
		t.Fatalf("stale approval reused after reset: %v", err)
	}
	if err := pool.addRemoteSync(tx); err != nil {
		t.Fatalf("fresh check: %v", err)
	}
}

func TestNEVMFramePoolAdmissionCapacity(t *testing.T) {
	pool, _, f := framePoolFixture(t, big.NewInt(1000000))
	tx := types.NewTx(f)
	for range cap(pool.frameAdmission.slots) {
		pool.frameAdmission.slots <- struct{}{}
	}
	if err := pool.addRemoteSync(tx); !errors.Is(err, txpool.ErrFrameBusy) || pool.Has(tx.Hash()) {
		t.Fatalf("busy pool: %v", err)
	}
	<-pool.frameAdmission.slots
	if err := pool.addRemoteSync(tx); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if len(pool.frameAdmission.slots) != 1 {
		t.Fatal("slot was not released")
	}
}
