// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

package rawdb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethdb"
)

// SYSCOIN: paired rollback needs to distinguish missing data from empty receipts.

// readExecutionValue distinguishes legitimate absence from failed or malformed
// reads. Execution must not turn a local database failure into a different EVM
// result and then attribute the resulting state mismatch to the block.
func readExecutionValue(db ethdb.KeyValueReader, key []byte, size int) ([]byte, error) {
	data, err := db.Get(key)
	if errors.Is(err, ethdb.ErrKeyNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(data) != size {
		return nil, fmt.Errorf("invalid execution metadata length %d, want %d", len(data), size)
	}
	return data, nil
}

// HasHeadMarkers reports whether the hot database has already recorded a head.
// An empty hot database attached to a freezer has no such markers yet.
func HasHeadMarkers(db ethdb.KeyValueReader) (bool, error) {
	for _, key := range [][]byte{headBlockKey, headHeaderKey, headFastBlockKey} {
		present, err := db.Has(key)
		if err != nil || present {
			return present, err
		}
	}
	return false, nil
}

// ReadSyscoinHeadHash requires all three persisted head markers to identify the
// same executed block. A missing or unreadable marker is not a genesis fallback.
func ReadSyscoinHeadHash(db ethdb.KeyValueReader) (common.Hash, error) {
	var head common.Hash
	for i, key := range [][]byte{headBlockKey, headHeaderKey, headFastBlockKey} {
		data, err := readExecutionValue(db, key, common.HashLength)
		if err != nil {
			return common.Hash{}, fmt.Errorf("read Syscoin head marker %q: %w", key, err)
		}
		hash := common.BytesToHash(data)
		if hash == (common.Hash{}) {
			return common.Hash{}, fmt.Errorf("missing Syscoin head marker %q", key)
		}
		if i > 0 && hash != head {
			return common.Hash{}, errors.New("inconsistent Syscoin head markers; rebuild Geth state explicitly")
		}
		head = hash
	}
	return head, nil
}

func ReadSYSHashWithError(db ethdb.KeyValueReader, n uint64) ([]byte, error) {
	return readExecutionValue(db, blockNumToSysKey(n), common.HashLength)
}

func GetNEVMAddressWithError(db ethdb.KeyValueReader, addr common.Address) ([]byte, error) {
	return readExecutionValue(db, nevmAddressKey(addr), 4)
}

func ReadBTCCheckpointIndexWithError(db ethdb.KeyValueReader, hash common.Hash) (uint64, error) {
	data, err := readExecutionValue(db, btcCheckpointH2IKey(hash), 8)
	if err != nil || data == nil {
		return 0, err
	}
	index := binary.BigEndian.Uint64(data)
	if index == 0 {
		return 0, errors.New("zero BTC checkpoint index")
	}
	return index, nil
}

// ReadBTCCheckpointIndexByBlockNumberWithError distinguishes a non-carrier
// block from an unreadable checkpoint mapping during canonical rollback.
func ReadBTCCheckpointIndexByBlockNumberWithError(db ethdb.KeyValueReader, n uint64) (uint64, error) {
	data, err := readExecutionValue(db, blockNumToBtcCheckpointIndexKey(n), 8)
	if err != nil || data == nil {
		return 0, err
	}
	index := binary.BigEndian.Uint64(data)
	if index == 0 {
		return 0, errors.New("zero BTC checkpoint carrier index")
	}
	return index, nil
}

func ReadBTCCheckpointHashWithError(db ethdb.KeyValueReader, index uint64) ([]byte, error) {
	return readExecutionValue(db, btcCheckpointI2HKey(index), common.HashLength)
}

func ReadBTCCheckpointLastIndexWithError(db ethdb.KeyValueReader) (uint64, error) {
	data, err := readExecutionValue(db, btcCheckpointLastKey, 8)
	if err != nil || data == nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(data), nil
}

func ReadDataHashWithError(db ethdb.KeyValueReader, hash common.Hash) ([]byte, error) {
	count, err := readDataHashRefCount(db, hash)
	if err != nil || count == 0 {
		return nil, err
	}
	return hash.Bytes(), nil
}

func ReadProofHashWithError(db ethdb.KeyValueReader, hash common.Hash) ([]byte, error) {
	count, err := readPoDARefCount(db, podaKey(proofEntry(hash)))
	if err != nil || count == 0 {
		return nil, err
	}
	return hash.Bytes(), nil
}

func ReadDataHashAt(db dataHashIndexReader, number uint64, block, hash common.Hash) ([]byte, error) {
	return readPoDAHashAt(db, number, block, hash, string(hash[:]))
}

func ReadProofHashAt(db dataHashIndexReader, number uint64, block, hash common.Hash) ([]byte, error) {
	return readPoDAHashAt(db, number, block, hash, proofEntry(hash))
}

// The tip uses live refcounts. A single indexed seek answers historical calls
// without replaying up to DataBlockLimit journals per lookup.
func readPoDAHashAt(db dataHashIndexReader, number uint64, block, hash common.Hash, entry string) ([]byte, error) {
	if block == (common.Hash{}) || ReadCanonicalHash(db, number) != block {
		return nil, fmt.Errorf("non-canonical PoDA block %d", number)
	}
	state, ok, err := readDataHashIndexState(db)
	if err != nil {
		return nil, err
	}
	start := dataHashWindowStart(number)
	if !ok || number > state.head || start < state.historyFloor {
		return nil, fmt.Errorf("PoDA history unavailable at block %d", number)
	}
	if number == state.head {
		if len(entry) == common.HashLength {
			return ReadDataHashWithError(db, hash)
		}
		return ReadProofHashWithError(db, hash)
	}
	prefix := podaHeightPrefix(entry)
	it := db.NewIterator(prefix, binary.BigEndian.AppendUint64(nil, start))
	defer it.Release()
	if !it.Next() {
		return nil, it.Error()
	}
	if len(it.Key()) != len(prefix)+8 || len(it.Value()) != 1 || it.Value()[0] != 1 {
		return nil, errors.New("invalid PoDA height entry")
	}
	height := binary.BigEndian.Uint64(it.Key()[len(prefix):])
	if height > number {
		return nil, nil
	}
	// Check the journal authorizing this positive result, including after rewind.
	entries, err := readCompleteDataHashes(db, height)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(entries, entry) {
		return nil, fmt.Errorf("inconsistent PoDA journal at block %d", height)
	}
	return hash.Bytes(), nil
}
