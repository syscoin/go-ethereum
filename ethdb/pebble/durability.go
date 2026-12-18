// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package pebble

// SYSCOIN: both Pebble generations provide a synchronous WAL fence for
// paired recovery, including legacy directories that still open on v1.
func (d *Database) SyncDurableKeyValue() error   { return d.SyncKeyValue() }
func (d *V1Database) SyncDurableKeyValue() error { return d.SyncKeyValue() }
