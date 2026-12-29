// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package legacypool

import (
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/holiman/uint256"
)

type frameResetChain struct {
	BlockChain
	blocks map[common.Hash]*types.Block
}

func (c *frameResetChain) GetBlock(hash common.Hash, number uint64) *types.Block {
	block := c.blocks[hash]
	if block == nil || block.NumberU64() != number {
		return nil
	}
	return block
}

// The discarded branch contains a previously included Frame. Its replacement
// parent restores the sender's nonce, making reinjection eligible again.
func frameResetFixture(t *testing.T, reorg bool) (*LegacyPool, *types.Header, *types.Header, *types.Transaction) {
	t.Helper()
	pool, head, frame := framePoolFixture(t, big.NewInt(1000000))
	tx := types.NewTx(frame)
	next := types.CopyHeader(head)
	next.Number, next.ParentHash = new(big.Int).Add(head.Number, common.Big1), head.Hash()
	if !reorg {
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatal(err)
		}
		return pool, head, next, tx
	}
	ancestorHeader := types.CopyHeader(head)
	ancestorHeader.Number.Sub(ancestorHeader.Number, common.Big1)
	ancestor := types.NewBlock(ancestorHeader, nil, nil, trie.NewStackTrie(nil))
	head = types.CopyHeader(head)
	head.ParentHash = ancestor.Hash()
	old := types.NewBlock(head, &types.Body{Transactions: types.Transactions{tx}}, nil, trie.NewStackTrie(nil))
	next = types.CopyHeader(head)
	next.Extra = []byte("replacement branch")
	replacement := types.NewBlock(next, nil, nil, trie.NewStackTrie(nil))
	pool.chain = &frameResetChain{pool.chain, map[common.Hash]*types.Block{
		ancestor.Hash(): ancestor, old.Hash(): old, replacement.Hash(): replacement,
	}}
	pool.mu.Lock()
	pool.currentHead.Store(old.Header())
	pool.currentState.SetNonce(frame.Sender, frame.Nonce+1, tracing.NonceChangeUnspecified)
	pool.mu.Unlock()
	return pool, old.Header(), replacement.Header(), tx
}

func TestNEVMFramePoolReorgApprovalOutsideLock(t *testing.T) {
	for _, valid := range []bool{true, false} {
		name := "revoked"
		if valid {
			name = "valid"
		}
		t.Run(name, func(t *testing.T) {
			pool, old, next, tx := frameResetFixture(t, true)
			frame := tx.FrameTx()
			code := pool.currentState.GetCode(frame.Sender)
			if !valid {
				code = []byte{0}
			}
			reads := 0
			reader := &approvalReader{pool.currentState.Reader(), frame.Sender, code, func() {
				reads++
				if !pool.mu.TryRLock() {
					t.Error("reorg reinjection executes approval under the pool mutex")
					return
				}
				pool.mu.RUnlock()
				if pool.Has(tx.Hash()) {
					t.Error("reinjected Frame became visible before approval")
				}
				if _, count := pool.Pending(txpool.PendingFilter{}); count != 0 {
					t.Error("reinjected Frame became selectable before approval")
				}
			}}
			pool.chain = &approvalChain{pool.chain, reader}
			pool.Reset(old, next)
			if reads == 0 || pool.Has(tx.Hash()) != valid {
				t.Fatalf("valid=%v reads=%d retained=%v", valid, reads, pool.Has(tx.Hash()))
			}
		})
	}
}

func TestNEVMFramePoolResetAdmissionLimits(t *testing.T) {
	for _, path := range []string{"retained", "reorg"} {
		for _, limit := range []string{"budget", "slots"} {
			t.Run(path+"/"+limit, func(t *testing.T) {
				pool, old, next, tx := frameResetFixture(t, path == "reorg")
				frame := tx.FrameTx()
				reads := 0
				reader := &approvalReader{pool.currentState.Reader(), frame.Sender, pool.currentState.GetCode(frame.Sender), func() { reads++ }}
				pool.chain = &approvalChain{pool.chain, reader}
				if limit == "budget" {
					pool.frameAdmission.budget = txpool.NewFrameBudget(1)
					if !pool.frameAdmission.budget.Allow(time.Now().Add(time.Hour), math.MaxUint64) {
						t.Fatal("could not consume initial budget")
					}
				} else {
					for range cap(pool.frameAdmission.slots) {
						pool.frameAdmission.slots <- struct{}{}
					}
				}
				pool.Reset(old, next)
				if reads != 0 || pool.Has(tx.Hash()) {
					t.Fatalf("saturated %s performed %d approval reads or retained Frame=%v", limit, reads, pool.Has(tx.Hash()))
				}
				if _, count := pool.Pending(txpool.PendingFilter{}); count != 0 {
					t.Fatal("saturated reset left a selectable Frame")
				}
				pool.frameAdmission.budget = txpool.NewFrameBudget(4)
				for len(pool.frameAdmission.slots) != 0 {
					<-pool.frameAdmission.slots
				}
				if err := pool.addRemoteSync(tx); err != nil || !pool.Has(tx.Hash()) || reads == 0 {
					t.Fatalf("retry after capacity recovered: error=%v retained=%v reads=%d", err, pool.Has(tx.Hash()), reads)
				}
			})
		}
	}
}

type frameResetFundedReader struct {
	state.Reader
	funded common.Address
}

func (r *frameResetFundedReader) Account(addr common.Address) (*types.StateAccount, error) {
	if addr == r.funded {
		return &types.StateAccount{Balance: uint256.NewInt(1e12), CodeHash: types.EmptyCodeHash.Bytes(), Root: types.EmptyRootHash}, nil
	}
	return r.Reader.Account(addr)
}

func TestNEVMFramePoolResetOrdinaryProgress(t *testing.T) {
	pool, old, next, tx := frameResetFixture(t, false)
	key, err := crypto.HexToECDSA("0000000000000000000000000000000000000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	addr := crypto.PubkeyToAddress(key.PublicKey)
	pool.mu.Lock()
	pool.currentState.SetBalance(addr, uint256.NewInt(1e12), tracing.BalanceIncreaseGenesisBalance)
	pool.mu.Unlock()
	first := pricedTransaction(0, params.TxGas, big.NewInt(10000), key)
	second := pricedTransaction(1, params.TxGas, big.NewInt(10000), key)
	if err := pool.addRemoteSync(first); err != nil {
		t.Fatal(err)
	}
	frame := tx.FrameTx()
	reads := 0
	base := &frameResetFundedReader{pool.currentState.Reader(), addr}
	reader := &approvalReader{base, frame.Sender, pool.currentState.GetCode(frame.Sender), func() {
		reads++
		if reads != 1 {
			return
		}
		if !pool.mu.TryRLock() {
			t.Error("ordinary pool operations blocked during reset approval")
			return
		}
		pool.mu.RUnlock()
		pending, count := pool.Pending(txpool.PendingFilter{})
		if count != 1 || len(pending[addr]) != 1 || pending[addr][0].Hash != first.Hash() {
			t.Error("ordinary pending transaction unavailable during Frame reset")
		}
		if err := pool.addRemote(second); err != nil {
			t.Errorf("ordinary insertion during Frame reset: %v", err)
		}
	}}
	pool.chain = &approvalChain{pool.chain, reader}
	pool.Reset(old, next)
	<-pool.requestPromoteExecutables(newAccountSet(pool.signer, addr))
	pending, count := pool.Pending(txpool.PendingFilter{})
	if reads == 0 || count != 3 || len(pending[addr]) != 2 || !pool.Has(tx.Hash()) {
		t.Fatalf("reads=%d pending=%d ordinary=%d Frame=%v", reads, count, len(pending[addr]), pool.Has(tx.Hash()))
	}
}

func TestNEVMFramePoolResetConcurrentSameTransaction(t *testing.T) {
	pool, old, next, tx := frameResetFixture(t, false)
	frame := tx.FrameTx()
	reads := 0
	reader := &approvalReader{pool.currentState.Reader(), frame.Sender, pool.currentState.GetCode(frame.Sender), func() {
		reads++
		if reads != 1 {
			return
		}
		if !pool.mu.TryRLock() {
			t.Error("concurrent admission blocked during Frame reset")
			return
		}
		pool.mu.RUnlock()
		if err := pool.addRemote(tx); err != nil {
			t.Errorf("concurrent same-hash admission: %v", err)
		}
	}}
	pool.chain = &approvalChain{pool.chain, reader}
	pool.Reset(old, next)
	<-pool.requestPromoteExecutables(newAccountSet(pool.signer, frame.Sender))
	if _, count := pool.Pending(txpool.PendingFilter{}); reads < 2 || count != 1 || !pool.Has(tx.Hash()) {
		t.Fatalf("reads=%d pending=%d retained=%v", reads, count, pool.Has(tx.Hash()))
	}
}

func TestNEVMFramePoolResetAnnouncements(t *testing.T) {
	for _, path := range []string{"retained", "reorg"} {
		t.Run(path, func(t *testing.T) {
			pool, old, next, tx := frameResetFixture(t, path == "reorg")
			frame := tx.FrameTx()
			reader := &approvalReader{pool.currentState.Reader(), frame.Sender, pool.currentState.GetCode(frame.Sender), func() {}}
			pool.chain = &approvalChain{pool.chain, reader}
			events := make(chan core.NewTxsEvent, 4)
			sub := pool.SubscribeTransactions(events, true)
			defer sub.Unsubscribe()
			pool.Reset(old, next)
			if !pool.Has(tx.Hash()) {
				t.Fatal("valid Frame missing after reset")
			}
			select {
			case event := <-events:
				if path != "reorg" || len(event.Txs) != 1 || event.Txs[0].Hash() != tx.Hash() {
					t.Fatalf("unexpected reset event: %v", event.Txs)
				}
			default:
				if path == "reorg" {
					t.Fatal("missing reorg reinjection announcement")
				}
			}
		})
	}
}
