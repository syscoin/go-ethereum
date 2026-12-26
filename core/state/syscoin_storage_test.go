// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: debug_storageRangeAt must not mutate the replayed transaction prefix.
package state

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/stretchr/testify/require"
)

func TestSyscoinStorageTrieForIteration(t *testing.T) {
	db := NewDatabaseForTesting()
	defer db.TrieDB().Close()
	s, err := New(types.EmptyRootHash, db)
	require.NoError(t, err)
	addr, slot := common.Address{1}, common.Hash{1}
	tr, err := s.StorageTrieForIteration(addr)
	require.NoError(t, err)
	require.Nil(t, tr)

	s.SetState(addr, slot, common.Hash{31: 1})
	root, err := s.Commit(params.Rules{}, 0)
	require.NoError(t, err)
	s, err = New(root, db)
	require.NoError(t, err)
	check := func(value byte) Trie {
		t.Helper()
		view, err := s.StorageTrieForIteration(addr)
		require.NoError(t, err)
		require.NotNil(t, view)
		got, err := view.GetStorage(addr, slot[:])
		require.NoError(t, err)
		require.Equal(t, common.Hash{31: value}, common.BytesToHash(got))
		return view
	}
	check(1)
	s.SetState(addr, slot, common.Hash{31: 2})
	s.Finalise(params.Rules{})
	check(2)

	snapshot := s.Snapshot()
	s.SetState(addr, slot, common.Hash{31: 3})
	require.NoError(t, check(3).DeleteStorage(addr, slot[:]))
	check(3)
	require.Equal(t, common.Hash{31: 2}, s.GetCommittedState(addr, slot))
	s.SetState(addr, slot, common.Hash{})
	check(0)
	s.RevertToSnapshot(snapshot)
	check(2)

	// Once the account owns an in-memory trie, mutating the view must
	// leave both that trie and the eventual commit intact.
	expected := s.IntermediateRoot(params.Rules{})
	require.NoError(t, check(2).DeleteStorage(addr, slot[:]))
	check(2)
	root, err = s.Commit(params.Rules{}, 1)
	require.NoError(t, err)
	require.Equal(t, expected, root)
	s, err = New(root, db)
	require.NoError(t, err)
	check(2)
}

func TestSyscoinStorageTrieRejectsUnifiedTree(t *testing.T) {
	db := newPBTState()
	defer db.TrieDB().Close()
	s, err := New(types.EmptyBinaryHash, db)
	require.NoError(t, err)
	addr, slot := common.Address{1}, common.Hash{1}
	s.SetState(addr, slot, common.Hash{31: 5})
	tr, err := s.StorageTrieForIteration(addr)
	require.ErrorContains(t, err, "PBT")
	require.Nil(t, tr)
	require.Equal(t, common.Hash{31: 5}, s.GetState(addr, slot))
}
