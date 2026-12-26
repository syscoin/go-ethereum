// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

// SYSCOIN: a best-effort sync must not be used as a crash fence.
package ethdb_test

import (
	"testing"

	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
)

func TestDurableSyncRejectsVolatileStore(t *testing.T) {
	db := memorydb.New()
	defer db.Close()
	if err := db.SyncKeyValue(); err != nil {
		t.Fatal(err)
	}
	if err := ethdb.SyncKeyValue(db); err == nil {
		t.Fatal("memory database acknowledged durable writes")
	}
}
