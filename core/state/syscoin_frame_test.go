// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Frame receipts must use the same reverted journal with and without tracing.
package state

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/stretchr/testify/require"
)

func TestSyscoinCurrentTxLogs(t *testing.T) {
	db := NewDatabaseForTesting()
	defer db.TrieDB().Close()
	s, err := New(types.EmptyRootHash, db)
	require.NoError(t, err)
	hooked := NewHookedState(s, &tracing.Hooks{})
	check := func(want ...*types.Log) {
		t.Helper()
		require.Equal(t, want, s.CurrentTxLogs())
		require.Equal(t, want, hooked.CurrentTxLogs())
	}
	first, second := common.Hash{1}, common.Hash{2}
	a, b, c := &types.Log{Data: []byte{1}}, &types.Log{Data: []byte{2}}, &types.Log{Data: []byte{3}}
	hooked.SetTxContext(first, 0, 0)
	s.AddLog(a)
	snapshot := hooked.Snapshot()
	hooked.AddLog(b)
	check(a, b)
	hooked.RevertToSnapshot(snapshot)
	check(a)
	s.SetTxContext(second, 1, 0)
	check()
	hooked.AddLog(c)
	check(c)
	require.Equal(t, second, c.TxHash)
	require.Equal(t, uint(1), c.Index)
	require.Equal(t, []*types.Log{a}, s.GetLogs(first, 1, common.Hash{}, 0))
}
