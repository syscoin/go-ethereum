// Copyright 2022 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package pathdb

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/rlp"
)

var (
	errMissJournal       = errors.New("journal not found")
	errMissVersion       = errors.New("version not found")
	errUnexpectedVersion = errors.New("unexpected journal version")
	errMissDiskRoot      = errors.New("disk layer root not found")
	errUnmatchedJournal  = errors.New("unmatched journal")
)

// journalVersion ensures that an incompatible journal is detected and discarded.
//
// Changelog:
//
// - Version 0: initial version
// - Version 1: storage.Incomplete field is removed
// - Version 2: add post-modification state values
// - Version 3: a flag has been added to indicate whether the storage slot key is the raw key or a hash
const journalVersion uint64 = 3

// loadJournal tries to parse the layer journal from the disk.
func (db *Database) loadJournal(diskRoot common.Hash) (layer, error) {
	journal := rawdb.ReadTrieJournal(db.diskdb)
	if len(journal) == 0 {
		return nil, errMissJournal
	}
	r := rlp.NewStream(bytes.NewReader(journal), 0)

	// Firstly, resolve the first element as the journal version
	version, err := r.Uint64()
	if err != nil {
		return nil, errMissVersion
	}
	if version != journalVersion {
		return nil, fmt.Errorf("%w want %d got %d", errUnexpectedVersion, journalVersion, version)
	}
	// Secondly, resolve the disk layer root, ensure it's continuous
	// with disk layer. Note now we can ensure it's the layer journal
	// correct version, so we expect everything can be resolved properly.
	var root common.Hash
	if err := r.Decode(&root); err != nil {
		return nil, errMissDiskRoot
	}
	// The journal is not matched with persistent state, discard them.
	// It can happen that geth crashes without persisting the journal.
	if !bytes.Equal(root.Bytes(), diskRoot.Bytes()) {
		return nil, fmt.Errorf("%w want %x got %x", errUnmatchedJournal, root, diskRoot)
	}
	// Load the disk layer from the journal
	base, err := db.loadDiskLayer(r)
	if err != nil {
		return nil, err
	}
	// Load all the diff layers from the journal
	head, err := db.loadDiffLayer(base, r)
	if err != nil {
		return nil, err
	}
	log.Debug("Loaded layer journal", "diskroot", diskRoot, "diffhead", head.rootHash())
	return head, nil
}

type journalStatus uint8

const (
	noJournal journalStatus = iota
	restoredJournal
	activeCheckpoint
)

// loadLayers restores the tree from its journal or the persistent base.
func (db *Database) loadLayers() *layerTree {
	// Retrieve the root node of persistent state.
	root, err := db.hasher(rawdb.ReadAccountTrieNode(db.diskdb, nil))
	if err != nil {
		log.Crit("Failed to compute node hash", "err", err)
	}
	// Load the layers by resolving the journal
	head, err := db.loadJournal(root)
	if err == nil {
		tree := newLayerTree(head)
		tree.journal = restoredJournal
		return tree
	}
	// journal is not matched(or missing) with the persistent state, discard
	// it. Display log for discarding journal, but try to avoid showing
	// useless information when the db is created from scratch.
	if !(root == types.EmptyRootHash && errors.Is(err, errMissJournal)) {
		log.Info("Failed to load journal, discard it", "err", err)
	}
	// Return single layer with persistent state.
	base := newDiskLayer(root, rawdb.ReadPersistentStateID(db.diskdb), db, nil, newBuffer(db.config.WriteBufferSize, nil, nil, 0))
	return newLayerTree(base)
}

// ResumeCheckpoint opts a restored journal into rebasing before the first
// mutation. Shutdown journals and live checkpoints share the same on-disk format.
func (db *Database) ResumeCheckpoint() {
	db.lock.Lock()
	defer db.lock.Unlock()
	if db.tree.journal == restoredJournal {
		db.tree.journal = activeCheckpoint
	}
}

// loadDiskLayer reads the binary blob from the layer journal, reconstructing
// a new disk layer on it.
func (db *Database) loadDiskLayer(r *rlp.Stream) (layer, error) {
	// Resolve disk layer root
	var root common.Hash
	if err := r.Decode(&root); err != nil {
		return nil, fmt.Errorf("load disk root: %v", err)
	}
	// Resolve the state id of disk layer, it can be different
	// with the persistent id tracked in disk, the id distance
	// is the number of transitions aggregated in disk layer.
	var id uint64
	if err := r.Decode(&id); err != nil {
		return nil, fmt.Errorf("load state id: %v", err)
	}
	stored := rawdb.ReadPersistentStateID(db.diskdb)
	if stored > id {
		return nil, fmt.Errorf("invalid state id: stored %d resolved %d", stored, id)
	}
	// Resolve nodes cached in aggregated buffer
	var nodes nodeSet
	if err := nodes.decode(r); err != nil {
		return nil, err
	}
	// Resolve flat state sets in aggregated buffer
	var states stateSet
	if err := states.decode(r); err != nil {
		return nil, err
	}
	return newDiskLayer(root, id, db, nil, newBuffer(db.config.WriteBufferSize, &nodes, &states, id-stored)), nil
}

// loadDiffLayer reads the next sections of a layer journal, reconstructing a new
// diff and verifying that it can be linked to the requested parent.
func (db *Database) loadDiffLayer(parent layer, r *rlp.Stream) (layer, error) {
	// Read the next diff journal entry
	var root common.Hash
	if err := r.Decode(&root); err != nil {
		// The first read may fail with EOF, marking the end of the journal
		if err == io.EOF {
			return parent, nil
		}
		return nil, fmt.Errorf("load diff root: %v", err)
	}
	var block uint64
	if err := r.Decode(&block); err != nil {
		return nil, fmt.Errorf("load block number: %v", err)
	}
	// Read in-memory trie nodes from journal
	var nodes nodeSet
	if err := nodes.decode(r); err != nil {
		return nil, err
	}
	// Read flat states set (with original value attached) from journal
	var stateSet StateSetWithOrigin
	if err := stateSet.decode(r); err != nil {
		return nil, err
	}
	return db.loadDiffLayer(newDiffLayer(parent, root, parent.stateID()+1, block, &nodes, &stateSet), r)
}

// journal implements the layer interface, marshaling the un-flushed trie nodes
// along with layer meta data into provided byte buffer.
func (dl *diskLayer) journal(w io.Writer) error {
	dl.lock.RLock()
	defer dl.lock.RUnlock()

	// Ensure the layer didn't get stale
	if dl.stale {
		return errSnapshotStale
	}
	// Step one, write the disk root into the journal.
	if err := rlp.Encode(w, dl.root); err != nil {
		return err
	}
	// Step two, write the corresponding state id into the journal
	if err := rlp.Encode(w, dl.id); err != nil {
		return err
	}
	// Step three, write the accumulated trie nodes into the journal
	if err := dl.buffer.nodes.encode(w); err != nil {
		return err
	}
	// Step four, write the accumulated flat states into the journal
	if err := dl.buffer.states.encode(w); err != nil {
		return err
	}
	log.Debug("Journaled pathdb disk layer", "root", dl.root)
	return nil
}

// journal implements the layer interface, writing the memory layer contents
// into a buffer to be stored in the database as the layer journal.
func (dl *diffLayer) journal(w io.Writer) error {
	dl.lock.RLock()
	defer dl.lock.RUnlock()

	// journal the parent first
	if err := dl.parent.journal(w); err != nil {
		return err
	}
	return dl.journalContent(w) // SYSCOIN: reuse immutable encoding during a flush.
}

// SYSCOIN BEGIN: Rebase live recovery journals atomically with physical state.
// journalContent writes only immutable diff data, without following parent
// pointers. A physical flush may already hold the locks that protect those
// pointers while rebasing a journal onto its new disk layer.
func (dl *diffLayer) journalContent(w io.Writer) error {
	// Everything below was journaled, persist this layer too
	if err := rlp.Encode(w, dl.root); err != nil {
		return err
	}
	if err := rlp.Encode(w, dl.block); err != nil {
		return err
	}
	// Write the accumulated trie nodes into buffer
	if err := dl.nodes.encode(w); err != nil {
		return err
	}
	// Write the associated flat state set into buffer
	if err := dl.states.encode(w); err != nil {
		return err
	}
	log.Debug("Journaled pathdb diff layer", "root", dl.root, "id", dl.stateID(), "block", dl.block)
	return nil
}

// liveJournal retains the selected branch's immutable diffs before cap starts
// changing their parent links. It is only encoded if cap actually flushes the
// physical base. No trie nodes or recent rollback layers are flattened by it.
type liveJournal struct {
	layers []*diffLayer // newest first
}

func newLiveJournal(head *diffLayer) *liveJournal {
	journal := new(liveJournal)
	for diff := head; diff != nil; {
		journal.layers = append(journal.layers, diff)
		diff, _ = diff.parentLayer().(*diffLayer)
	}
	return journal
}

// write stages a journal matching the physical state in the same batch. A
// crash can therefore expose either the old base and journal, or the new
// pair, never a new base that invalidates a previously acknowledged checkpoint.
func (j *liveJournal) write(batch ethdb.KeyValueWriter, root common.Hash, id uint64) error {
	if j == nil {
		return nil
	}
	var base int
	for base = 0; base < len(j.layers); base++ {
		if j.layers[base].id == id && j.layers[base].root == root {
			break
		}
	}
	if base == len(j.layers) {
		return errors.New("journal flush base is outside selected branch")
	}
	journal := new(bytes.Buffer)
	if err := rlp.Encode(journal, journalVersion); err != nil {
		return err
	}
	if err := rlp.Encode(journal, root); err != nil {
		return err
	}
	// The buffer is fully persisted by this batch. Only newer diffs remain.
	disk := &diskLayer{root: root, id: id, buffer: newBuffer(0, nil, nil, 0)}
	if err := disk.journal(journal); err != nil {
		return err
	}
	for i := base - 1; i >= 0; i-- {
		if err := j.layers[i].journalContent(journal); err != nil {
			return err
		}
	}
	return rawdb.WriteTrieJournalChecked(batch, journal.Bytes())
}

// SYSCOIN END: Rebase live recovery journals atomically with physical state.

// Journal commits an entire diff hierarchy to disk into a single journal entry.
// This is meant to be used during shutdown to persist the layer without
// flattening everything down (bad for reorgs). And this function will mark the
// database as read-only to prevent all following mutation to disk.
//
// The supplied root must be a valid trie hash value.
func (db *Database) Journal(root common.Hash) error {
	return db.journal(root, true)
}

// SYSCOIN: Checkpoint preserves the live diff hierarchy without disabling
// subsequent imports/rollbacks. Later physical flushes rebase the journal in
// the same batch as the trie nodes, preserving recovery after further imports.
// The caller must sync the hot database before treating the staged journal and
// its matching head markers as durable.
func (db *Database) Checkpoint(root common.Hash) error {
	return db.journal(root, false)
}

func (db *Database) journal(root common.Hash, readOnly bool) error {
	// SYSCOIN: exclude mutations while selecting and serializing the layers.
	db.lock.Lock()
	defer db.lock.Unlock()
	if db.readOnly {
		return errDatabaseReadOnly
	}
	if !readOnly {
		if err := db.modifyAllowed(); err != nil {
			return err
		}
	}
	// Retrieve the head layer to journal from.
	l := db.tree.get(root)
	if l == nil {
		return fmt.Errorf("triedb layer [%#x] missing", root)
	}
	disk := db.tree.bottom()
	if l, ok := l.(*diffLayer); ok {
		log.Info("Persisting dirty state to disk", "head", l.block, "root", root, "layers", l.id-disk.id+disk.buffer.layers)
	} else { // disk layer only on noop runs (likely) or deep reorgs (unlikely)
		log.Info("Persisting dirty state to disk", "root", root, "layers", disk.buffer.layers)
	}
	start := time.Now()

	// SYSCOIN: sync histories before replacing either a live or shutdown journal.
	// Waiting for Close leaves an interrupted shutdown with an unusable journal.
	if db.freezer != nil {
		if err := db.freezer.Sync(); err != nil {
			return err
		}
	}
	// Firstly write out the metadata of journal
	journal := new(bytes.Buffer)
	if err := rlp.Encode(journal, journalVersion); err != nil {
		return err
	}
	// Secondly write out the state root in disk, ensure all layers
	// on top are continuous with disk.
	// SYSCOIN: the empty-path account node uses the prefix itself as its key.
	// Preserve read failures before replacing the journal; only a typed miss
	// identifies an absent base that the hasher may interpret as an empty trie.
	diskBlob, err := db.diskdb.Get(rawdb.TrieNodeAccountPrefix)
	if err != nil {
		if !errors.Is(err, ethdb.ErrKeyNotFound) {
			return fmt.Errorf("read journal disk root: %w", err)
		}
		diskBlob = nil
	}
	diskRoot, err := db.hasher(diskBlob)
	if err != nil {
		return err
	}
	if err := rlp.Encode(journal, diskRoot); err != nil {
		return err
	}
	// Finally write out the journal of each layer in reverse order.
	if err := l.journal(journal); err != nil {
		return err
	}
	// Store the journal into the database and return
	// SYSCOIN: a recovery fence must return storage errors, never a false ack.
	if err := rawdb.WriteTrieJournalChecked(db.diskdb, journal.Bytes()); err != nil {
		return err
	}
	if !readOnly {
		db.tree.journal = activeCheckpoint
	}

	// Set the db in read only mode to reject all following mutations
	db.readOnly = readOnly // SYSCOIN: only shutdown journaling disables writes.
	log.Info("Persisted dirty state to disk", "size", common.StorageSize(journal.Len()), "elapsed", common.PrettyDuration(time.Since(start)))
	return nil
}
