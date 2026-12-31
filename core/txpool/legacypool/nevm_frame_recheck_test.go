// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package legacypool

import (
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

func assertFrameDeferred(t *testing.T, pool *LegacyPool, tx *types.Transaction) {
	t.Helper()
	if pool.Has(tx.Hash()) || pool.Get(tx.Hash()) != nil || pool.GetRLP(tx.Hash(), 69) != nil || pool.GetMetadata(tx.Hash()) != nil {
		t.Fatal("deferred Frame became visible without current approval")
	}
	if _, count := pool.Pending(txpool.PendingFilter{}); count != 0 {
		t.Fatal("deferred Frame became selectable")
	}
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	if len(pool.frameRechecks) != 1 || pool.frameRechecks[0].tx.Hash() != tx.Hash() {
		t.Fatal("busy Frame was not retained for automatic retry")
	}
}

func TestNEVMFramePoolDeferredRetry(t *testing.T) {
	for _, path := range []string{"retained", "reorg"} {
		for _, limit := range []string{"budget", "slots"} {
			t.Run(path+"/"+limit, func(t *testing.T) {
				pool, old, next, tx := frameResetFixture(t, path == "reorg")
				frame := tx.FrameTx()
				pool.chain = &approvalChain{pool.chain, &approvalReader{pool.currentState.Reader(), frame.Sender, pool.currentState.GetCode(frame.Sender), func() {}}}
				events := make(chan core.NewTxsEvent, 4)
				sub := pool.SubscribeTransactions(events, true)
				defer sub.Unsubscribe()
				if limit == "budget" {
					if !pool.frameRevalidation.budget.Allow(time.Now().Add(time.Hour), math.MaxUint64) {
						t.Fatal("could not consume revalidation budget")
					}
				} else {
					pool.frameRevalidation.slots <- struct{}{}
				}
				pool.Reset(old, next)
				assertFrameDeferred(t, pool, tx)
				select {
				case <-events:
					t.Fatal("deferred Frame was announced")
				default:
				}
				if limit == "budget" {
					pool.frameRevalidation.budget.Allow(time.Now().Add(2*time.Hour), 0)
				} else {
					<-pool.frameRevalidation.slots
				}
				// No resubmission, new head, or explicit promotion request.
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					_, count := pool.Pending(txpool.PendingFilter{})
					pool.mu.RLock()
					done := count == 1 && len(pool.frameRechecks) == 0
					pool.mu.RUnlock()
					if done {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				if _, count := pool.Pending(txpool.PendingFilter{}); count != 1 || !pool.Has(tx.Hash()) {
					t.Fatal("automatic retry did not restore Frame after capacity returned")
				}
				// Wait for the scheduler to finish its event delivery before checking.
				<-pool.requestPromoteExecutables(newAccountSet(pool.signer))
				select {
				case event := <-events:
					if path != "reorg" || len(event.Txs) != 1 || event.Txs[0].Hash() != tx.Hash() {
						t.Fatalf("unexpected retry announcement: %v", event.Txs)
					}
				default:
					if path == "reorg" {
						t.Fatal("missing reorg retry announcement")
					}
				}
				select {
				case <-events:
					t.Fatal("duplicate retry announcement")
				default:
				}
			})
		}
	}
}

func TestNEVMFramePoolDeferredRechecksCurrentState(t *testing.T) {
	for _, change := range []string{"nonce", "funds", "authorization"} {
		t.Run(change, func(t *testing.T) {
			pool, old, next, tx := frameResetFixture(t, false)
			pool.frameRevalidation.slots <- struct{}{}
			pool.Reset(old, next)
			assertFrameDeferred(t, pool, tx)
			pool.mu.Lock()
			switch change {
			case "nonce":
				pool.currentState.SetNonce(tx.FrameTx().Sender, tx.Nonce()+1, tracing.NonceChangeUnspecified)
			case "funds":
				pool.currentState.SetBalance(tx.FrameTx().Sender, new(uint256.Int), tracing.BalanceChangeUnspecified)
			case "authorization":
				pool.currentState.SetCode(tx.FrameTx().Sender, []byte{0}, tracing.CodeChangeUnspecified)
			}
			pool.mu.Unlock()
			<-pool.frameRevalidation.slots
			<-pool.requestPromoteExecutables(newAccountSet(pool.signer))
			if pool.Has(tx.Hash()) {
				t.Fatal("deferred Frame reused an obsolete authorization")
			}
			pool.mu.RLock()
			defer pool.mu.RUnlock()
			if len(pool.frameRechecks) != 0 || pool.frameRecheckSlots != 0 {
				t.Fatal("canonical rejection was retained as a transient failure")
			}
		})
	}
}

func TestNEVMFramePoolDeferredBounds(t *testing.T) {
	pool, _, frame := framePoolFixture(t, big.NewInt(1000000))
	first := types.NewTx(frame)
	frame.Nonce++
	second := types.NewTx(frame)
	frame.Nonce++
	third := types.NewTx(frame)
	pool.mu.Lock()
	defer pool.mu.Unlock()
	pool.config.GlobalSlots, pool.config.GlobalQueue = 1, 1
	added := time.Now().Add(-time.Minute)
	pool.frameRechecks = []frameRecheck{{first, added, true}}
	checks := pool.takeFrameRechecks(types.Transactions{first, second, third}, nil)
	if len(checks) != 2 || checks[0].tx.Hash() != first.Hash() || checks[1].tx.Hash() != second.Hash() || checks[0].added != added || !checks[0].announced || pool.frameRecheckSlots != 2 {
		t.Fatal("deferred FIFO did not preserve age, announcement, deduplication, and slot bound")
	}
	pool.frameRecheckSlots = 0
	pool.retainFrameRechecks(checks, []error{txpool.ErrFrameBusy, errFrameHeadChanged})
	pool.config.Lifetime = time.Second
	checks = pool.takeFrameRechecks(nil, nil)
	if len(checks) != 1 || checks[0].tx.Hash() != second.Hash() || pool.frameRecheckSlots != 1 {
		t.Fatal("deferred expiry was extended by retry")
	}
	pool.frameRecheckSlots = 0
	pool.retainFrameRechecks(checks, []error{core.ErrInsufficientFunds})
	if len(pool.frameRechecks) != 0 || pool.frameRecheckSlots != 0 {
		t.Fatal("permanent failure remained deferred")
	}
}

func TestNEVMFramePoolDeferredSharesCapacity(t *testing.T) {
	pool, old, next, tx := frameResetFixture(t, false)
	pool.frameRevalidation.slots <- struct{}{}
	pool.Reset(old, next)
	assertFrameDeferred(t, pool, tx)
	key, err := crypto.HexToECDSA("0000000000000000000000000000000000000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	addr := crypto.PubkeyToAddress(key.PublicKey)
	pool.mu.Lock()
	pool.config.GlobalSlots, pool.config.GlobalQueue = 1, 1
	pool.currentState.SetBalance(addr, uint256.NewInt(1e12), tracing.BalanceIncreaseGenesisBalance)
	pool.mu.Unlock()
	first := pricedTransaction(0, params.TxGas, big.NewInt(10000), key)
	if err := pool.addRemoteSync(first); err != nil {
		t.Fatal(err)
	}
	// Replacing an ordinary transaction credits only its predecessor's slots;
	// it must retain the slot reserved by the deferred Frame.
	replacement := pricedTransaction(0, params.TxGas, big.NewInt(11000), key)
	if err := pool.addRemoteSync(replacement); err != nil {
		t.Fatal(err)
	}
	second := pricedTransaction(1, params.TxGas, big.NewInt(10000), key)
	if err := pool.addRemoteSync(second); err == nil {
		t.Fatal("ordinary insertion consumed the deferred Frame reservation")
	}
	pool.mu.RLock()
	if pool.all.Slots()+pool.frameRecheckSlots != 2 {
		t.Errorf("aggregate storage was not bounded: live=%d deferred=%d", pool.all.Slots(), pool.frameRecheckSlots)
	}
	pool.mu.RUnlock()
	<-pool.frameRevalidation.slots
	<-pool.requestPromoteExecutables(newAccountSet(pool.signer))
	if !pool.Has(tx.Hash()) || !pool.Has(replacement.Hash()) {
		t.Fatal("capacity reservation did not restore both transactions")
	}
}

func TestNEVMFramePoolDeferredChangedParentDuringApproval(t *testing.T) {
	for _, change := range []string{"head", "state"} {
		t.Run(change, func(t *testing.T) {
			pool, old, next, tx := frameResetFixture(t, false)
			frame := tx.FrameTx()
			reads := 0
			reader := &approvalReader{pool.currentState.Reader(), frame.Sender, pool.currentState.GetCode(frame.Sender), func() {
				reads++
				if reads != 1 {
					return
				}
				pool.mu.Lock()
				defer pool.mu.Unlock()
				if change == "head" {
					head := types.CopyHeader(pool.currentHead.Load())
					head.Extra = []byte("same-height replacement")
					pool.currentHead.Store(head)
				} else {
					pool.currentState = pool.currentState.Copy()
				}
			}}
			pool.chain = &approvalChain{pool.chain, reader}
			pool.Reset(old, next)
			assertFrameDeferred(t, pool, tx)
			<-pool.requestPromoteExecutables(newAccountSet(pool.signer))
			if reads < 2 || !pool.Has(tx.Hash()) {
				t.Fatal("parent change did not require a fresh approval")
			}
		})
	}
}

func TestNEVMFramePoolRetrySchedulerDoesNotBlockEvents(t *testing.T) {
	pool, _, frame := framePoolFixture(t, big.NewInt(1000000))
	tx := types.NewTx(frame)
	pool.mu.Lock()
	// Allow the retry ticker to run while a pending replacement owns mu.
	time.Sleep(1100 * time.Millisecond)
	sent := make(chan struct{})
	go func() {
		pool.queueTxEvent(tx)
		close(sent)
	}()
	select {
	case <-sent:
		pool.mu.Unlock()
	case <-time.After(2 * time.Second):
		pool.mu.Unlock()
		<-sent
		t.Fatal("retry scheduler blocked the event sender on the pool mutex")
	}
}

func TestNEVMFramePoolDeferredPreservesOwedEvent(t *testing.T) {
	pool, old, next, tx := frameResetFixture(t, false)
	events := make(chan core.NewTxsEvent, 4)
	sub := pool.SubscribeTransactions(events, true)
	defer sub.Unsubscribe()
	pool.frameRevalidation.slots <- struct{}{}
	// Model the scheduler's pending replacement event at a busy reset.
	pool.queueTxEvent(tx)
	pool.Reset(old, next)
	assertFrameDeferred(t, pool, tx)
	<-pool.frameRevalidation.slots
	<-pool.requestPromoteExecutables(newAccountSet(pool.signer))
	select {
	case event := <-events:
		if len(event.Txs) != 1 || event.Txs[0].Hash() != tx.Hash() {
			t.Fatal("unexpected deferred replacement event")
		}
	default:
		t.Fatal("busy reset lost an owed replacement event")
	}
}
