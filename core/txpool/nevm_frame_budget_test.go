// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package txpool

import (
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/params"
)

func TestFrameBudgetClockCannotRewind(t *testing.T) {
	b := NewFrameBudget(1)
	start := time.Unix(100, 0)
	next := start.Add(time.Second)
	for _, attempt := range []struct {
		at  time.Time
		gas uint64
	}{{start, 2 * params.MaxTxGas}, {next, params.MaxTxGas / 2}, {start, params.MaxTxGas / 2}} {
		if !b.Allow(attempt.at, attempt.gas) {
			t.Fatal("valid budget denied")
		}
	}
	if b.Allow(next, 1) {
		t.Fatal("out of order timestamp replenished spent budget")
	}
	if !b.Allow(next.Add(time.Second), params.MaxTxGas) {
		t.Fatal("normal refill failed")
	}
}
