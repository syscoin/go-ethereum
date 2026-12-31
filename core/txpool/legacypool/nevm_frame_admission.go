// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package legacypool

import (
	"errors"
	"math/big"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
)

// SYSCOIN: bound parallel and sustained speculative execution independently.
// Never wait for a slot while holding the pool lock.
type frameAdmission struct {
	slots  chan struct{}
	budget *txpool.FrameBudget
}

func newFrameAdmission() frameAdmission {
	// SYSCOIN: partition the total two-worker/four-share ceiling between
	// arrivals and revalidation, so arrivals cannot consume both lanes.
	return frameAdmission{slots: make(chan struct{}, 1), budget: txpool.NewFrameBudget(2)}
}

var errFrameHeadChanged = errors.New("Frame parent changed during admission, retry")

// Only valid for one admission batch. A reset replaces the parent or live state,
// even when the replacement has the same height.
type frameBatch struct {
	head     *types.Header
	live     *state.StateDB
	approved map[*types.Transaction]struct{}
}

func (pool *LegacyPool) approveFrames(txs []*types.Transaction, errs []error) *frameBatch {
	return pool.approveFramesUsing(txs, errs, &pool.frameAdmission)
}

func (pool *LegacyPool) approveFramesUsing(txs []*types.Transaction, errs []error, admission *frameAdmission) *frameBatch {
	pool.mu.RLock()
	batch := &frameBatch{pool.currentHead.Load(), pool.currentState, make(map[*types.Transaction]struct{})}
	pool.mu.RUnlock()

	var snapshot *state.StateDB
	var unavailable error
	now := time.Now()
	for i, tx := range txs {
		if errs[i] != nil || tx.Type() != types.FrameTxType {
			continue
		}
		if unavailable != nil {
			errs[i] = unavailable
			continue
		}
		if pool.currentHead.Load() != batch.head {
			errs[i] = errFrameHeadChanged
			continue
		}
		if err := pool.validateTxBasics(tx, batch.head); err != nil {
			errs[i] = err
			continue
		}
		if snapshot == nil {
			// SYSCOIN: bound state-reader creation as well as EVM execution.
			select {
			case admission.slots <- struct{}{}:
				defer func() { <-admission.slots }()
			default:
				unavailable = txpool.ErrFrameBusy
				errs[i] = unavailable
				continue
			}
			// StateAt opens a fresh view without copying the live pool's
			// entire account cache under its mutex.
			head := batch.head
			snapshot, unavailable = pool.chain.StateAt(head.Root, head.Number, head.Time)
			if unavailable != nil {
				errs[i] = unavailable
				continue
			}
			if snapshot == batch.live {
				// Some in-memory backends share their StateDB.
				pool.mu.Lock()
				snapshot = snapshot.Copy()
				pool.mu.Unlock()
			}
		}
		// The pending prefix and replacement terms are only meaningful
		// at insertion. Check the parent nonce and funds before the EVM.
		opts := &txpool.ValidationOptionsWithState{
			State: snapshot, Config: pool.chainconfig, Head: batch.head,
			ExistingExpenditure: func(common.Address) *big.Int { return new(big.Int) },
			ExistingCost:        func(common.Address, uint64) *big.Int { return nil },
		}
		// Claimed senders are not authenticated yet. Cheap canonical failures
		// must not consume execution capacity needed by valid envelopes.
		if errs[i] = txpool.ValidateTransactionBalance(tx, pool.signer, opts); errs[i] != nil {
			continue
		}
		if !admission.budget.Allow(now, tx.Gas()) {
			errs[i] = txpool.ErrFrameBusy
			continue
		}
		errs[i] = txpool.ValidateTransactionWithState(tx, pool.signer, opts)
		if errs[i] == nil {
			batch.approved[tx] = struct{}{}
		}
	}
	return batch
}

// validate runs under the lock. Every Frame path must supply an approval
// obtained outside that lock; there is no synchronous EVM fallback.
func (batch *frameBatch) validate(tx *types.Transaction, signer types.Signer, opts *txpool.ValidationOptionsWithState) error {
	if tx.Type() != types.FrameTxType {
		return txpool.ValidateTransactionWithState(tx, signer, opts)
	}
	if batch == nil {
		return errFrameHeadChanged
	}
	if _, ok := batch.approved[tx]; !ok || opts.Head != batch.head || opts.State != batch.live {
		return errFrameHeadChanged
	}
	return txpool.ValidateTransactionBalance(tx, signer, opts)
}
