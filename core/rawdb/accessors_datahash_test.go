// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package rawdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/rlp"
)

// Original untyped journal encoding, retained for compatibility tests.
func writeDataHashesRecord(db ethdb.KeyValueWriter, number uint64, hashes []*common.Hash) error {
	encoded, err := rlp.EncodeToBytes(hashes)
	if err != nil {
		return err
	}
	return db.Put(dataHashesKey(number), encoded)
}

func testDataHash(tag byte) *common.Hash {
	hash := new(common.Hash)
	hash[31] = tag
	return hash
}

func writeEmptyJournals(t *testing.T, db ethdb.Database, first, last uint64) {
	t.Helper()
	batch := db.NewBatch()
	for number := first; number <= last; number++ {
		if err := writeDataHashesRecord(batch, number, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := batch.Write(); err != nil {
		t.Fatal(err)
	}
}

func testDataHashCount(t *testing.T, db ethdb.KeyValueReader, hash common.Hash) uint64 {
	t.Helper()
	count, err := readDataHashRefCount(db, hash)
	if err != nil {
		t.Fatal(err)
	}
	return count
}

// SYSCOIN: commit expiry after a lookup captured its result. With Has+Get,
// deletion falls between the two reads; a single Get retains its valid snapshot.
type expiringDataHashReader struct {
	ethdb.Database
	expire             func()
	hasCalls, getCalls int
}

func (db *expiringDataHashReader) Has(key []byte) (bool, error) {
	db.hasCalls++
	exists, err := db.Database.Has(key)
	db.expire()
	return exists, err
}

func (db *expiringDataHashReader) Get(key []byte) ([]byte, error) {
	db.getCalls++
	value, err := db.Database.Get(key)
	db.expire()
	return value, err
}

func TestDataHashReadConcurrentExpiry(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	hash := *testDataHash(0x71)
	if err := db.Put(dataHashKey(hash), binary.BigEndian.AppendUint64(nil, 1)); err != nil {
		t.Fatal(err)
	}
	reader := &expiringDataHashReader{Database: db, expire: func() {
		batch := db.NewBatch()
		if err := batch.Delete(dataHashKey(hash)); err != nil {
			t.Fatal(err)
		}
		if err := batch.Write(); err != nil {
			t.Fatal(err)
		}
	}}
	count, err := readDataHashRefCount(reader, hash)
	if err != nil || count != 1 {
		t.Fatalf("expiry invalidated captured refcount: count=%d err=%v", count, err)
	}
	if reader.hasCalls != 0 || reader.getCalls != 1 {
		t.Fatalf("non-atomic lookup: Has=%d Get=%d", reader.hasCalls, reader.getCalls)
	}
	if got := ReadDataHash(db, hash); len(got) != 0 {
		t.Fatalf("expired hash still present: %x", got)
	}
}

func TestDataHashReadPreservesDatabaseAndEncodingErrors(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	hash := *testDataHash(0x72)
	wantErr := errors.New("data-hash I/O failure")
	reader := failingDataHashReader{Database: db, key: dataHashKey(hash), err: wantErr}
	if _, err := readDataHashRefCount(reader, hash); !errors.Is(err, wantErr) {
		t.Fatalf("missing key hid database error: %v", err)
	}
	for _, value := range [][]byte{nil, {0}, make([]byte, 8)} {
		if err := db.Put(dataHashKey(hash), value); err != nil {
			t.Fatal(err)
		}
		if _, err := readDataHashRefCount(db, hash); err == nil {
			t.Fatalf("invalid refcount accepted: %x", value)
		}
	}
}

func TestDataHashIndexMigratesLegacyPresenceToRefcounts(t *testing.T) {
	db := NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	shared, stale := testDataHash(0x11), testDataHash(0x12)
	if err := writeDataHashesRecord(db, 1, []*common.Hash{shared}); err != nil {
		t.Fatal(err)
	}
	if err := writeDataHashesRecord(db, 2, []*common.Hash{shared}); err != nil {
		t.Fatal(err)
	}
	if err := db.Put(dataHashKey(*shared), []byte{0}); err != nil {
		t.Fatal(err)
	}
	if err := db.Put(dataHashKey(*stale), []byte{0}); err != nil {
		t.Fatal(err)
	}

	if err := EnsureDataHashIndex(db, 2); err != nil {
		t.Fatal(err)
	}
	if got := testDataHashCount(t, db, *shared); got != 2 {
		t.Fatalf("shared refcount = %d, want 2", got)
	}
	if got := ReadDataHash(db, *stale); len(got) != 0 {
		t.Fatalf("stale legacy membership survived rebuild: %x", got)
	}
	state, initialized, err := readDataHashIndexState(db)
	if err != nil || !initialized || state.head != 2 || state.historyFloor != 0 {
		t.Fatalf("unexpected migrated state: %+v initialized=%v err=%v", state, initialized, err)
	}
}

func TestDataHashIndexDuplicateExpiryRollbackAndRestart(t *testing.T) {
	db := NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	shared, tip, replacement := testDataHash(0x21), testDataHash(0x22), testDataHash(0x23)
	if err := writeDataHashesRecord(db, 1, []*common.Hash{shared}); err != nil {
		t.Fatal(err)
	}
	if err := writeDataHashesRecord(db, 2, []*common.Hash{shared}); err != nil {
		t.Fatal(err)
	}
	writeEmptyJournals(t, db, 3, DataBlockLimit)
	if err := EnsureDataHashIndex(db, DataBlockLimit); err != nil {
		t.Fatal(err)
	}

	if err := WriteDataHashes(db, db, DataBlockLimit+1, []*common.Hash{tip}); err != nil {
		t.Fatal(err)
	}
	if got := testDataHashCount(t, db, *shared); got != 1 {
		t.Fatalf("newer duplicate was lost when block 1 expired: count=%d", got)
	}
	if got := ReadRawDataHashes(db, 1); len(got) != 1 || *got[0] != *shared {
		t.Fatalf("expired block journal was not retained: %v", got)
	}

	// SYSCOIN: retries are no-ops, not permission to replace canonical data.
	if err := WriteDataHashes(db, db, DataBlockLimit+1, []*common.Hash{tip}); err != nil {
		t.Fatal(err)
	}
	if err := WriteDataHashes(db, db, DataBlockLimit+1, []*common.Hash{replacement}); err == nil {
		t.Fatal("same-height replacement was accepted without a disconnect")
	}
	if got := testDataHashCount(t, db, *tip); got != 1 || len(ReadDataHash(db, *replacement)) != 0 {
		t.Fatalf("retry changed canonical membership: tip count=%d", got)
	}

	DeleteDataHashes(db, db, DataBlockLimit+1)
	if got := ReadDataHash(db, *tip); len(got) != 0 {
		t.Fatalf("disconnected tip membership survived: %x", got)
	}
	if got := testDataHashCount(t, db, *shared); got != 2 {
		t.Fatalf("rollback did not restore expired publication: count=%d", got)
	}

	if err := WriteDataHashes(db, db, DataBlockLimit+1, nil); err != nil {
		t.Fatal(err)
	}
	if err := WriteDataHashes(db, db, DataBlockLimit+2, nil); err != nil {
		t.Fatal(err)
	}
	if got := ReadDataHash(db, *shared); len(got) != 0 {
		t.Fatalf("hash survived expiry of its final publication: %x", got)
	}
	if err := EnsureDataHashIndex(db, DataBlockLimit+2); err != nil {
		t.Fatal(err)
	}
	if got := ReadDataHash(db, *shared); len(got) != 0 {
		t.Fatalf("restart rebuild changed expired membership: %x", got)
	}
}

func TestDataHashIndexBoundedHistoryFailsClosed(t *testing.T) {
	db := NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	old := testDataHash(0x31)
	if err := writeDataHashesRecord(db, 1, []*common.Hash{old}); err != nil {
		t.Fatal(err)
	}
	if err := writeDataHashIndexState(db, dataHashIndexState{head: 2 * DataBlockLimit}); err != nil {
		t.Fatal(err)
	}
	writeEmptyJournals(t, db, DataBlockLimit+1, DataBlockLimit+1)
	if err := WriteDataHashes(db, db, 2*DataBlockLimit+1, nil); err != nil {
		t.Fatal(err)
	}
	if got := ReadRawDataHashes(db, 1); len(got) != 0 {
		t.Fatalf("journal beyond bounded history was retained: %v", got)
	}
	state, _, err := readDataHashIndexState(db)
	if err != nil || state.historyFloor != 2 {
		t.Fatalf("history floor = %d, want 2 (err=%v)", state.historyFloor, err)
	}
	WriteCanonicalHash(db, *old, 1)
	if _, err := ReadProofHashAt(db, 1, *old, *old); err == nil {
		t.Fatal("answered historical receipt query beyond retained journals")
	}
	batch := db.NewBatch()
	if err := RebuildDataHashIndex(batch, db, DataBlockLimit); err == nil {
		t.Fatal("deep rewind rebuilt from unavailable history")
	}
}

func TestDataHashIndexDetectsMissingCompleteJournal(t *testing.T) {
	db := NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	if err := EnsureDataHashIndex(db, 0); err != nil {
		t.Fatal(err)
	}
	hash := testDataHash(0x73)
	if err := WriteDataHashes(db, db, 1, nil); err != nil {
		t.Fatal(err)
	}
	if err := WriteDataHashes(db, db, 2, []*common.Hash{hash}); err != nil {
		t.Fatal(err)
	}
	for _, number := range []uint64{1, 2} {
		journal, err := db.Get(dataHashesKey(number))
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Delete(dataHashesKey(number)); err != nil {
			t.Fatal(err)
		}
		if err := EnsureDataHashIndex(db, 2); err == nil {
			t.Fatalf("missing complete journal at height %d was treated as empty", number)
		}
		if err := db.Put(dataHashesKey(number), journal); err != nil {
			t.Fatal(err)
		}
	}
	if err := EnsureDataHashIndex(db, 2); err != nil {
		t.Fatalf("complete journals did not rebuild: %v", err)
	}
}

func TestDataHashIndexRewindRequiresHistoricalRecords(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	if err := writeDataHashIndexState(db, dataHashIndexState{head: 10}); err != nil {
		t.Fatal(err)
	}
	writeEmptyJournals(t, db, 1, 2)
	if err := EnsureDataHashIndex(db, 3); err == nil {
		t.Fatal("rewind inferred an empty third journal")
	}
	writeEmptyJournals(t, db, 3, 3)
	if err := EnsureDataHashIndex(db, 3); err != nil {
		t.Fatal(err)
	}
	state, _, err := readDataHashIndexState(db)
	if err != nil || state.head != 3 {
		t.Fatalf("rewound index = %+v, err = %v", state, err)
	}
}

func TestDataHashIndexUpgradeRequiresCompleteHistory(t *testing.T) {
	db := NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	hash := testDataHash(0x74)
	if err := writeDataHashesRecord(db, 2, []*common.Hash{hash}); err != nil {
		t.Fatal(err)
	}
	var legacy [17]byte
	legacy[0] = 1
	binary.BigEndian.PutUint64(legacy[1:9], 2)
	if err := db.Put(dataHashIndexStateKey, legacy[:]); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDataHashIndex(db, 2); err == nil {
		t.Fatal("accepted a missing pre-upgrade journal")
	}
	stored, err := db.Get(dataHashIndexStateKey)
	if err != nil || !bytes.Equal(stored, legacy[:]) {
		t.Fatalf("failed migration changed the original index state: %x (%v)", stored, err)
	}
	writeEmptyJournals(t, db, 1, 1)
	if err := EnsureDataHashIndex(db, 2); err != nil {
		t.Fatalf("verified historical journal did not migrate: %v", err)
	}
	if err := WriteDataHashes(db, db, 3, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Delete(dataHashesKey(3)); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDataHashIndex(db, 3); err == nil {
		t.Fatal("missing post-migration empty journal was accepted")
	}
}

type failingDataHashReader struct {
	ethdb.Database
	key []byte
	err error
}

func (db failingDataHashReader) Get(key []byte) ([]byte, error) {
	if bytes.Equal(key, db.key) {
		return nil, db.err
	}
	return db.Database.Get(key)
}

func TestDataHashIndexRebuildPropagatesJournalReadError(t *testing.T) {
	db := NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	hash := testDataHash(0x41)
	if err := writeDataHashesRecord(db, 1, []*common.Hash{hash}); err != nil {
		t.Fatal(err)
	}
	wantErr := errors.New("journal read failed")
	reader := failingDataHashReader{Database: db, key: dataHashesKey(1), err: wantErr}
	if err := RebuildDataHashIndex(db.NewBatch(), reader, 1); !errors.Is(err, wantErr) {
		t.Fatalf("rebuild error = %v, want %v", err, wantErr)
	}
}

func TestDataHashIndexRebuildRejectsCanonicalHeadAdvance(t *testing.T) {
	db := NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	if err := EnsureDataHashIndex(db, 0); err != nil {
		t.Fatal(err)
	}
	if err := RebuildDataHashIndex(db.NewBatch(), db, 1); err == nil {
		t.Fatal("rebuild treated a missing canonical journal as an empty block")
	}
}

func TestDataHashIndexRejectsLegacyValueAfterMigration(t *testing.T) {
	db := NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	hash := testDataHash(0x51)
	if err := db.Put(dataHashKey(*hash), []byte{0}); err != nil {
		t.Fatal(err)
	}
	if _, err := readDataHashRefCount(db, *hash); err == nil {
		t.Fatal("legacy presence sentinel was accepted as a refcount")
	}
	var count [8]byte
	binary.BigEndian.PutUint64(count[:], 1)
	if err := db.Put(dataHashKey(*hash), count[:]); err != nil {
		t.Fatal(err)
	}
	if got := testDataHashCount(t, db, *hash); got != 1 {
		t.Fatalf("refcount = %d, want 1", got)
	}
}

// SYSCOIN: The legacy index retained only the current 50,001-block window.
// Its first disconnect needs one older journal, so migration must refuse that
// rollback without staging any partial index mutation.
func TestMigratedDataHashIndexUnavailableRollbackIsNonMutating(t *testing.T) {
	db := NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	head := uint64(DataBlockLimit + 1)
	writeEmptyJournals(t, db, dataHashWindowStart(head), head-1)
	tip := testDataHash(0x61)
	if err := writeDataHashesRecord(db, head, []*common.Hash{tip}); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDataHashIndex(db, head); err != nil {
		t.Fatal(err)
	}

	batch := db.NewBatch()
	if _, err := TryDeleteDataHashes(batch, db, head); err == nil {
		t.Fatal("migrated index accepted rollback below its retained-history floor")
	}
	// Even committing the rejected staging batch must be a no-op.
	if err := batch.Write(); err != nil {
		t.Fatal(err)
	}
	state, initialized, err := readDataHashIndexState(db)
	if err != nil || !initialized || state.head != head || state.historyFloor != 2 {
		t.Fatalf("index changed after rejected rollback: state=%+v initialized=%v err=%v", state, initialized, err)
	}
	if got := testDataHashCount(t, db, *tip); got != 1 {
		t.Fatalf("tip membership changed after rejected rollback: count=%d", got)
	}
	if got := ReadRawDataHashes(db, head); len(got) != 1 || *got[0] != *tip {
		t.Fatalf("tip journal changed after rejected rollback: %v", got)
	}
	// A restart at the unchanged canonical head remains valid.
	if err := EnsureDataHashIndex(db, head); err != nil {
		t.Fatalf("restart repair at unchanged head failed: %v", err)
	}

	// Advancing once moves the rollback target onto the retained migration-head
	// journal. The earlier rejected batch must not poison later progress.
	if err := WriteDataHashes(db, db, head+1, nil); err != nil {
		t.Fatalf("append after rejected rollback: %v", err)
	}
	rollback := db.NewBatch()
	if _, err := TryDeleteDataHashes(rollback, db, head+1); err != nil {
		t.Fatalf("rollback after retained history advanced: %v", err)
	}
	if err := rollback.Write(); err != nil {
		t.Fatal(err)
	}
	state, initialized, err = readDataHashIndexState(db)
	if err != nil || !initialized || state.head != head || state.historyFloor != 2 {
		t.Fatalf("index after valid append/rollback: state=%+v initialized=%v err=%v", state, initialized, err)
	}
	if got := testDataHashCount(t, db, *tip); got != 1 {
		t.Fatalf("tip membership after valid append/rollback: count=%d", got)
	}
	if err := EnsureDataHashIndex(db, head); err != nil {
		t.Fatalf("restart repair after valid append/rollback failed: %v", err)
	}
}

func TestNativeProofReceiptLifecycle(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	if err := EnsureDataHashIndex(db, 0); err != nil {
		t.Fatal(err)
	}
	h := testDataHash(0x42)
	check := func(proof, data bool) {
		t.Helper()
		r, err := ReadProofHashWithError(db, *h)
		if err != nil || bytes.Equal(r, h[:]) != proof || bytes.Equal(ReadDataHash(db, *h), h[:]) != data {
			t.Fatalf("want receipt=%t data=%t, got %x %x %v", proof, data, r, ReadDataHash(db, *h), err)
		}
	}
	if err := WriteDataHashes(db, db, 1, nil, h); err != nil {
		t.Fatal(err)
	}
	check(true, false)
	if err := WriteDataHashes(db, db, 1, []*common.Hash{h}); err == nil {
		t.Fatal("retry changed type")
	}
	if err := WriteDataHashes(db, db, 2, []*common.Hash{h}, h); err != nil {
		t.Fatal(err)
	}
	check(true, true)
	if hashes := ReadRawDataHashes(db, 2); len(hashes) != 1 || *hashes[0] != *h {
		t.Fatalf("ordinary data projection changed: %v", hashes)
	}
	writeEmptyJournals(t, db, 3, DataBlockLimit)
	if err := writeDataHashIndexState(db, dataHashIndexState{head: DataBlockLimit}); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDataHashIndex(db, DataBlockLimit); err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 2; i++ {
		if err := WriteDataHashes(db, db, DataBlockLimit+i, nil); err != nil {
			t.Fatal(err)
		}
		check(i == 1, i == 1)
	}
	DeleteDataHashes(db, db, DataBlockLimit+2)
	check(true, true)
	if err := EnsureDataHashIndex(db, DataBlockLimit+1); err != nil {
		t.Fatal(err)
	}
	check(true, true)
	if err := writeDataHashJournal(db, 2, dataHashJournal{"bad"}); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDataHashIndex(db, DataBlockLimit+1); err == nil {
		t.Fatal("accepted malformed journal")
	}
}

func TestPoDAHistory(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	if err := EnsureDataHashIndex(db, 0); err != nil {
		t.Fatal(err)
	}
	proof := testDataHash(0x37)
	block := func(n uint64) common.Hash {
		return common.BytesToHash(binary.BigEndian.AppendUint64(nil, n))
	}
	check := func(n uint64, receipt, blob bool) {
		t.Helper()
		got, err := ReadProofHashAt(db, n, block(n), *proof)
		if err != nil || bytes.Equal(got, proof[:]) != receipt {
			t.Fatalf("receipt at %d: got %x %v, want membership %t", n, got, err, receipt)
		}
		got, err = ReadDataHashAt(db, n, block(n), *proof)
		if err != nil || bytes.Equal(got, proof[:]) != blob {
			t.Fatalf("DA at %d: got %x %v, want membership %t", n, got, err, blob)
		}
	}
	for n := uint64(1); n <= DataBlockLimit+4; n++ {
		var receipts, blobs []*common.Hash
		if n == 1 || n == 3 {
			receipts = []*common.Hash{proof, proof}
		}
		if n == 2 || n == 4 {
			blobs = []*common.Hash{proof, proof}
		}
		if err := WriteDataHashes(db, db, n, blobs, receipts...); err != nil {
			t.Fatal(err)
		}
		WriteCanonicalHash(db, block(n), n)
	}
	check(1, true, false)
	check(DataBlockLimit+2, true, true)
	check(DataBlockLimit+3, false, true)
	check(DataBlockLimit+4, false, false)
	if err := EnsureDataHashIndex(db, DataBlockLimit+4); err != nil {
		t.Fatal(err)
	}
	check(1, true, false)
	check(DataBlockLimit+2, true, true)
	check(DataBlockLimit+3, false, true)
	check(DataBlockLimit+4, false, false)
	if _, err := ReadProofHashAt(db, 1, block(2), *proof); err == nil {
		t.Fatal("accepted mismatched canonical hash")
	}
	if err := EnsureDataHashIndex(db, 2); err != nil {
		t.Fatal(err)
	}
	if err := WriteDataHashes(db, db, 3, nil); err != nil {
		t.Fatal(err)
	}
	// Neither forward publication may remain after rebuilding at height 2.
	for _, entry := range []string{proofEntry(*proof), string(proof[:])} {
		it := db.NewIterator(podaHeightPrefix(entry), binary.BigEndian.AppendUint64(nil, 3))
		defer it.Release()
		if it.Next() || it.Error() != nil {
			t.Fatalf("unexpected retained publication: %x %v", it.Key(), it.Error())
		}
	}
}
