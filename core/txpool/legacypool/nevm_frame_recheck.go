// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package legacypool

import (
	"errors"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
)

// SYSCOIN: deferred transactions have no selection or propagation authority.
// Preserve their age and prior announcement across retries and head changes.
type frameRecheck struct {
	tx        *types.Transaction
	added     time.Time
	announced bool
}

// Called under pool.mu. Only formerly admitted or reorged transactions enter
// this queue. Its own slot ceiling also bounds storage during reset execution.
func (pool *LegacyPool) takeFrameRechecks(fresh types.Transactions, announced map[common.Hash]struct{}) []frameRecheck {
	previous := pool.frameRechecks
	pool.frameRechecks = nil
	var checks []frameRecheck
	var slots int
	seen := make(map[common.Hash]struct{})
	now := time.Now()
	appendCheck := func(check frameRecheck) {
		hash := check.tx.Hash()
		if _, ok := seen[hash]; ok || pool.all.Get(hash) != nil || now.Sub(check.added) > pool.config.Lifetime {
			return
		}
		cost := numSlots(check.tx)
		if uint64(pool.all.Slots()+slots+cost) > pool.config.GlobalSlots+pool.config.GlobalQueue {
			return
		}
		slots += cost
		seen[hash] = struct{}{}
		checks = append(checks, check)
	}
	for _, check := range previous {
		appendCheck(check)
	}
	for _, tx := range fresh {
		_, known := announced[tx.Hash()]
		appendCheck(frameRecheck{tx: tx, added: now, announced: known})
	}
	pool.frameRecheckSlots = slots
	return checks
}

// Called under pool.mu after final insertion has rechecked parent identity.
func (pool *LegacyPool) retainFrameRechecks(checks []frameRecheck, errs []error) {
	for i, check := range checks {
		if (errors.Is(errs[i], txpool.ErrFrameBusy) || errors.Is(errs[i], errFrameHeadChanged)) && pool.all.Get(check.tx.Hash()) == nil {
			pool.frameRechecks = append(pool.frameRechecks, check)
			pool.frameRecheckSlots += numSlots(check.tx)
		}
	}
}
