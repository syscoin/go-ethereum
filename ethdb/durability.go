// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package ethdb

import "errors"

// SYSCOIN: generic SyncKeyValue also succeeds on volatile backends. Recovery
// must be acknowledged only by backends that explicitly provide a crash fence.
type DurableKeyValueSyncer interface {
	SyncDurableKeyValue() error
}

// SyncKeyValue waits for durable storage of preceding key-value writes.
func SyncKeyValue(db KeyValueStore) error {
	if syncer, ok := db.(DurableKeyValueSyncer); ok {
		return syncer.SyncDurableKeyValue()
	}
	return errors.New("key-value durability barrier unsupported")
}
