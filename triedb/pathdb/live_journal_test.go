// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package pathdb

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/ethdb/pebble"
)

// SYSCOIN: Fail only the physical flush's atomic journal batch, after its trie
// nodes have already been staged. Direct checkpoint writes remain available.
type liveJournalFaultDB struct {
	ethdb.Database
	err                error
	failJournalPut     bool
	failWriteAt        int
	journalPuts        int
	journalBatchWrites int
}

func (db *liveJournalFaultDB) NewBatch() ethdb.Batch {
	return &liveJournalFaultBatch{Batch: db.Database.NewBatch(), db: db}
}

func (db *liveJournalFaultDB) NewBatchWithSize(size int) ethdb.Batch {
	return &liveJournalFaultBatch{Batch: db.Database.NewBatchWithSize(size), db: db}
}

type liveJournalFaultBatch struct {
	ethdb.Batch
	db         *liveJournalFaultDB
	hasJournal bool
}

func (batch *liveJournalFaultBatch) Put(key, value []byte) error {
	if bytes.Equal(key, []byte("TrieJournal")) {
		batch.hasJournal = true
		batch.db.journalPuts++
		if batch.db.failJournalPut {
			return batch.db.err
		}
	}
	return batch.Batch.Put(key, value)
}

func (batch *liveJournalFaultBatch) Write() error {
	if batch.hasJournal {
		batch.db.journalBatchWrites++
		if batch.db.journalBatchWrites == batch.db.failWriteAt {
			return batch.db.err
		}
	}
	return batch.Batch.Write()
}

// SYSCOIN: Reopen only persisted KV rows, without the original trie/cache or a
// clean shutdown journal. This retains every write, including those preceding
// the injected failure; no selective write loss manufactures the outcome.
func reopenLiveJournalImage(t *testing.T, source ethdb.Database) *Database {
	t.Helper()
	image := rawdb.NewMemoryDatabase()
	it := source.NewIterator(nil, nil)
	defer it.Release()
	for it.Next() {
		if err := image.Put(bytes.Clone(it.Key()), bytes.Clone(it.Value())); err != nil {
			t.Fatal(err)
		}
	}
	if err := it.Error(); err != nil {
		t.Fatal(err)
	}
	cold := New(image, &Config{NoAsyncFlush: true})
	t.Cleanup(func() {
		cold.Close()
		image.Close()
	})
	return cold
}

func verifyLiveJournalRoots(t *testing.T, fixture *tester, db *Database, roots ...common.Hash) {
	t.Helper()
	check := *fixture
	check.db = db
	for _, root := range roots {
		if db.tree.get(root) == nil {
			t.Fatalf("cold restart lost checkpoint ancestry %x", root)
		}
		if err := check.verifyState(root); err != nil {
			t.Fatalf("cold restart changed account/storage state at %x: %v", root, err)
		}
	}
}

func TestShutdownJournalOrdinaryFlush(t *testing.T) {
	fixture := newTester(t, &testerConfig{layers: maxDiffLayers})
	defer fixture.release()
	head := fixture.lastHash()
	if err := fixture.db.Journal(head); err != nil {
		t.Fatal(err)
	}
	cold := reopenLiveJournalImage(t, fixture.db.diskdb)
	verifyLiveJournalRoots(t, fixture, cold, head)
	store := &liveJournalFaultDB{Database: cold.diskdb}
	cold.diskdb = store
	cold.tree.bottom().buffer.limit = 1
	restarted := *fixture
	restarted.db = cold
	for i := 0; i < 2; i++ {
		child, nodes, states := restarted.generate(head, false)
		if err := cold.Update(child, head, uint64(maxDiffLayers+i), nodes, states); err != nil {
			t.Fatal(err)
		}
		head = child
	}
	if id := rawdb.ReadPersistentStateID(store); id != 2 || store.journalPuts != 0 {
		t.Fatalf("two ordinary flushes advanced the base to %d and staged %d journals", id, store.journalPuts)
	}
}

func TestLiveJournalAtomicFlushFailures(t *testing.T) {
	for _, mode := range []string{"journal-put", "batch-write"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newTester(t, &testerConfig{layers: maxDiffLayers})
			defer fixture.db.diskdb.Close()
			closed := false
			defer func() {
				if !closed {
					fixture.db.Close()
				}
			}()
			acknowledged := fixture.lastHash()
			if err := fixture.db.Checkpoint(acknowledged); err != nil {
				t.Fatal(err)
			}
			oldRoot := bytes.Clone(rawdb.ReadAccountTrieNode(fixture.db.diskdb, nil))
			oldID := rawdb.ReadPersistentStateID(fixture.db.diskdb)
			oldJournal := bytes.Clone(rawdb.ReadTrieJournal(fixture.db.diskdb))
			injected := errors.New("injected live journal flush failure")
			store := &liveJournalFaultDB{Database: fixture.db.diskdb, err: injected}
			if mode == "journal-put" {
				store.failJournalPut = true
			} else {
				store.failWriteAt = 1
			}
			fixture.db.diskdb = store
			// Even with asynchronous flushing enabled, the failing import
			// must see the paired write error.
			fixture.db.config.NoAsyncFlush = false
			// Exercise ordinary Update/cap, accelerating only its normal dirty
			// buffer threshold. Keep the production number of retained layers.
			fixture.db.tree.bottom().buffer.limit = 1
			child, nodes, states := fixture.generate(acknowledged, false)
			if err := fixture.db.Update(child, acknowledged, uint64(maxDiffLayers), nodes, states); !errors.Is(err, injected) {
				t.Fatalf("ordinary physical flush returned %v, want injected failure", err)
			}
			if store.journalPuts != 1 {
				t.Fatalf("journal batch fault was not reached exactly once: %d", store.journalPuts)
			}
			if !bytes.Equal(oldRoot, rawdb.ReadAccountTrieNode(store, nil)) ||
				oldID != rawdb.ReadPersistentStateID(store) ||
				!bytes.Equal(oldJournal, rawdb.ReadTrieJournal(store)) {
				t.Fatal("failed atomic flush partially changed physical state or checkpoint")
			}
			cold := reopenLiveJournalImage(t, store)
			verifyLiveJournalRoots(t, fixture, cold, acknowledged)

			// A restarted checkpoint must keep protecting its endpoint during
			// another ordinary flush, without an explicit new Checkpoint call.
			if err := cold.ResumeCheckpoint(); err != nil {
				t.Fatal(err)
			}
			cold.tree.bottom().buffer.limit = 1
			if err := cold.Update(child, acknowledged, uint64(maxDiffLayers), nodes, states); err != nil {
				t.Fatalf("retry after cold restart: %v", err)
			}
			if rawdb.ReadPersistentStateID(cold.diskdb) <= oldID {
				t.Fatal("restarted update did not advance the physical base")
			}
			verifyLiveJournalRoots(t, fixture, reopenLiveJournalImage(t, cold.diskdb), acknowledged, child)

			// A failed checkpoint must let the restart reopen the same
			// history files even when Close returns the original error.
			ancient, err := store.AncientDatadir()
			if err != nil {
				t.Fatal(err)
			}
			err = fixture.db.Close()
			closed = true
			if !errors.Is(err, injected) {
				t.Fatalf("close error %v, want the failed flush", err)
			}
			freezer, err := rawdb.NewStateFreezer(ancient, false)
			if err != nil {
				t.Fatalf("failed flush left history locked: %v", err)
			}
			freezer.Close()
		})
	}
}

func TestLiveJournalInterruptedFullCommit(t *testing.T) {
	fixture := newTester(t, &testerConfig{layers: 3})
	defer fixture.release()
	acknowledged := fixture.lastHash()
	if err := fixture.db.Checkpoint(acknowledged); err != nil {
		t.Fatal(err)
	}
	oldJournal := bytes.Clone(rawdb.ReadTrieJournal(fixture.db.diskdb))
	injected := errors.New("injected second recursive flush failure")
	store := &liveJournalFaultDB{Database: fixture.db.diskdb, err: injected, failWriteAt: 2}
	fixture.db.diskdb = store
	// SYSCOIN: Full Commit recursively flushes multiple physical bases. Even
	// its first successful batch must retain the acknowledged upper layers if
	// the following batch fails, rather than waiting for Commit to finish.
	if err := fixture.db.Commit(acknowledged, false); !errors.Is(err, injected) {
		t.Fatalf("recursive commit returned %v, want injected failure", err)
	}
	if store.journalBatchWrites != 2 || rawdb.ReadPersistentStateID(store) != 1 {
		t.Fatalf("expected one committed base before failure; writes=%d stateID=%d", store.journalBatchWrites, rawdb.ReadPersistentStateID(store))
	}
	if bytes.Equal(oldJournal, rawdb.ReadTrieJournal(store)) {
		t.Fatal("successful intermediate flush did not replace the journal")
	}
	verifyLiveJournalRoots(t, fixture, reopenLiveJournalImage(t, store), fixture.roots...)
}

// SYSCOIN: on upgrade a file journal can shadow the KV journal. Simulate a
// failed fence and reopen from the original file before retrying the handoff.
type checkpointSyncFault struct {
	ethdb.Database
	err error
}

func (db *checkpointSyncFault) SyncDurableKeyValue() error { return db.err }

func TestLiveJournalFileHandoff(t *testing.T) {
	kv, err := pebble.New(t.TempDir(), 16, 16, "", false)
	if err != nil {
		t.Fatal(err)
	}
	fixture := newTester(t, &testerConfig{layers: 3, journalDir: t.TempDir(), kvdb: kv})
	defer fixture.release()
	head := fixture.lastHash()
	path := fixture.db.journalPath()
	if err := fixture.db.Journal(head); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	store, config := fixture.db.diskdb, fixture.db.config
	reopen := func(disk ethdb.Database) {
		t.Helper()
		if err := fixture.db.Close(); err != nil {
			t.Fatal(err)
		}
		fixture.db = New(disk, config)
	}
	failure := errors.New("injected checkpoint handoff sync failure")
	reopen(&checkpointSyncFault{Database: store, err: failure})
	if err := fixture.db.ResumeCheckpoint(); !errors.Is(err, failure) {
		t.Fatalf("checkpoint fence returned %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, old) || fixture.db.tree.checkpoint {
		t.Fatal("failed handoff retired the original file or activated the checkpoint")
	}
	reopen(store)
	if err := fixture.db.ResumeCheckpoint(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file still shadows paired journal: %v", err)
	}
	if err := fixture.verifyState(head); err != nil {
		t.Fatal(err)
	}
	fixture.extend(1)
	child := fixture.lastHash()
	if err := fixture.db.Checkpoint(child); err != nil {
		t.Fatal(err)
	}
	if err := ethdb.SyncKeyValue(store); err != nil {
		t.Fatal(err)
	}
	reopen(store)
	verifyLiveJournalRoots(t, fixture, fixture.db, head, child)
}
