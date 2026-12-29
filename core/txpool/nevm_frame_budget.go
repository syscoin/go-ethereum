// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package txpool

import (
	"errors"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/params"
	"golang.org/x/time/rate"
)

// SYSCOIN: transient local admission policy. Neither a peer protocol violation
// nor a block validity rule.
var ErrFrameBusy = errors.New("Frame admission busy, retry later")

// FrameBudget meters attempted authorizations, including rejected ones.
type FrameBudget struct {
	mu    sync.Mutex
	last  time.Time
	limit *rate.Limiter
}

// NewFrameBudget allows one conventional transaction gas cap per second per
// share, with two seconds of burst capacity. The node has multiple shares so
// a single peer cannot consume the entire sustained budget.
func NewFrameBudget(shares int) *FrameBudget {
	perSecond := int(params.MaxTxGas) * shares
	return &FrameBudget{limit: rate.NewLimiter(rate.Limit(perSecond), 2*perSecond)}
}

// Allow charges upfront. A minimum charge bounds small-call overhead. A single
// state-gas allowance can use a full burst. Frame GasLimits independently caps
// aggregate execution plus intrinsic gas at MaxTxGas, including failed calls.
func (b *FrameBudget) Allow(now time.Time, gas uint64) bool {
	// Concurrent batches can arrive out of timestamp order. The rate limiter
	// must never move its refill clock backwards.
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Before(b.last) {
		now = b.last
	}
	b.last = now
	charge := min(max(gas, params.MaxTxGas/64), uint64(b.limit.Burst()))
	return b.limit.AllowN(now, int(charge))
}
