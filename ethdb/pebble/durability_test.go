// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package pebble

import (
	"errors"
	"sync"
	"testing"

	"github.com/cockroachdb/pebble"
	pebbleV2 "github.com/cockroachdb/pebble/v2"
	vfsV2 "github.com/cockroachdb/pebble/v2/vfs"
	"github.com/cockroachdb/pebble/vfs"
	"github.com/ethereum/go-ethereum/ethdb"
)

// SYSCOIN: discard unsynced WAL bytes before reopening the real Pebble engine.
func TestSyncKeyValueCrashV1(t *testing.T) {
	for _, fence := range []bool{false, true} {
		name := "without-fence"
		if fence {
			name = "with-fence"
		}
		t.Run(name, func(t *testing.T) {
			fs := vfs.NewStrictMem()
			// The database directory already exists before recovery. Use the
			// strict FS root, as Pebble's own crash/WAL tests do, so this test
			// discards database writes rather than an unsynced parent mkdir.
			engine, err := pebble.Open("", &pebble.Options{FS: fs})
			if err != nil {
				t.Fatal(err)
			}
			db := &V1Database{db: engine, writeOptions: pebble.NoSync}
			if err := db.Put([]byte("pair"), []byte("C")); err != nil {
				t.Fatal(err)
			}
			if err := ethdb.SyncKeyValue(db); err != nil {
				t.Fatal(err)
			}
			if err := db.Put([]byte("pair"), []byte("P")); err != nil {
				t.Fatal(err)
			}
			if fence {
				if err := ethdb.SyncKeyValue(db); err != nil {
					t.Fatal(err)
				}
			}
			fs.SetIgnoreSyncs(true)
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			fs.ResetToSyncedState()
			fs.SetIgnoreSyncs(false)
			reopened, err := pebble.Open("", &pebble.Options{FS: fs})
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			value, closer, err := reopened.Get([]byte("pair"))
			if err != nil {
				t.Fatal(err)
			}
			defer closer.Close()
			want := "C"
			if fence {
				want = "P"
			}
			if string(value) != want {
				t.Fatalf("crash pair %q, want %q", value, want)
			}
			if err := ethdb.SyncKeyValue(db); err == nil {
				t.Fatal("closed backend acknowledged durability")
			}
		})
	}
}

// SYSCOIN: take the crash image before clean shutdown so Close cannot
// make the most recent write durable on behalf of the recovery barrier.
func TestSyncKeyValueCrashV2(t *testing.T) {
	for _, fence := range []bool{false, true} {
		name := "without-fence"
		if fence {
			name = "with-fence"
		}
		t.Run(name, func(t *testing.T) {
			fs := vfsV2.NewCrashableMem()
			engine, err := pebbleV2.Open("", &pebbleV2.Options{FS: fs})
			if err != nil {
				t.Fatal(err)
			}
			db := &Database{db: engine, writeOptions: pebbleV2.NoSync}
			defer db.Close()
			for _, generation := range []string{"C", "P"} {
				batch := db.NewBatch()
				for _, key := range []string{"pair", "canonical", "head"} {
					if err := batch.Put([]byte(key), []byte(generation)); err != nil {
						t.Fatal(err)
					}
				}
				if err := batch.Write(); err != nil {
					t.Fatal(err)
				}
				batch.Close()
				if generation == "C" || fence {
					if err := ethdb.SyncKeyValue(db); err != nil {
						t.Fatal(err)
					}
				}
			}
			crash := fs.CrashClone(vfsV2.CrashCloneCfg{UnsyncedDataPercent: 0})
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := pebbleV2.Open("", &pebbleV2.Options{FS: crash})
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			want := "C"
			if fence {
				want = "P"
			}
			for _, key := range []string{"pair", "canonical", "head"} {
				value, closer, err := reopened.Get([]byte(key))
				if err != nil {
					t.Fatal(err)
				}
				got := string(value)
				if err := closer.Close(); err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Fatalf("crash %s = %q, want %q", key, got, want)
				}
			}
		})
	}
}

// SYSCOIN: the fence must serialize with Close, honor the exclusive writer
// lock, and fail on read-only and closed backends of either format.
func TestSyncKeyValueLifecycle(t *testing.T) {
	for _, v1 := range []bool{true, false} {
		name := "v2"
		closed, readOnly := pebbleV2.ErrClosed, pebbleV2.ErrReadOnly
		if v1 {
			name = "v1"
			closed, readOnly = pebble.ErrClosed, pebble.ErrReadOnly
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			open := func(ro bool) (ethdb.KeyValueStore, error) {
				if v1 {
					return NewV1(dir, 16, 16, t.Name(), ro)
				}
				return New(dir, 16, 16, t.Name(), ro)
			}
			db, err := open(false)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if other, err := open(false); err == nil {
				other.Close()
				t.Fatal("another writer acquired the live database lock")
			}
			if err := db.Put([]byte("pair"), []byte("P")); err != nil {
				t.Fatal(err)
			}
			if err := ethdb.SyncKeyValue(db); err != nil {
				t.Fatal(err)
			}
			const workers = 4
			ready := sync.WaitGroup{}
			ready.Add(workers)
			start := make(chan struct{})
			result := make(chan error, workers)
			for range workers {
				go func() {
					ready.Done()
					<-start
					result <- ethdb.SyncKeyValue(db)
				}()
			}
			ready.Wait()
			close(start)
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			for range workers {
				if err := <-result; err != nil && !errors.Is(err, closed) {
					t.Fatalf("barrier while closing: %v", err)
				}
			}
			if err := ethdb.SyncKeyValue(db); !errors.Is(err, closed) {
				t.Fatalf("barrier after close: %v", err)
			}
			if NeedsV1(dir) != v1 {
				t.Fatal("database format unexpectedly changed")
			}
			ro, err := open(true)
			if err != nil {
				t.Fatal(err)
			}
			defer ro.Close()
			if got, err := ro.Get([]byte("pair")); err != nil || string(got) != "P" {
				t.Fatalf("reopened pair %q: %v", got, err)
			}
			if err := ethdb.SyncKeyValue(ro); !errors.Is(err, readOnly) {
				t.Fatalf("read-only barrier: %v", err)
			}
		})
	}
}
