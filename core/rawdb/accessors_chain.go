// Copyright 2018 The go-ethereum Authors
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

package rawdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/misc/eip4844"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/types/bal"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

const (
	// SYSCOIN
	DataBlockLimit = 50001
)

// ReadCanonicalHash retrieves the hash assigned to a canonical block number.
func ReadCanonicalHash(db ethdb.Reader, number uint64) common.Hash {
	var data []byte
	db.ReadAncients(func(reader ethdb.AncientReaderOp) error {
		data, _ = reader.Ancient(ChainFreezerHashTable, number)
		if len(data) == 0 {
			// Get it by hash from leveldb
			data, _ = db.Get(headerHashKey(number))
		}
		return nil
	})
	return common.BytesToHash(data)
}

// ReadCanonicalHashWithError distinguishes an absent mapping from a failed or
// malformed lookup, including when the canonical hash lives in the freezer.
func ReadCanonicalHashWithError(db ethdb.Reader, number uint64) (common.Hash, error) {
	var data []byte
	err := db.ReadAncients(func(reader ethdb.AncientReaderOp) error {
		// SYSCOIN: v1.17 hash rows are retained from zero, independently of
		// body, receipt and block access list pruning.
		frozen, err := reader.Ancients()
		if err != nil && !errors.Is(err, errNotSupported) {
			return err
		}
		if err == nil && number < frozen {
			data, err = reader.Ancient(ChainFreezerHashTable, number)
			if err == nil && len(data) != common.HashLength {
				return fmt.Errorf("invalid ancient canonical hash length %d", len(data))
			}
		} else {
			data, err = readExecutionValue(db, headerHashKey(number), common.HashLength)
		}
		return err
	})
	if err != nil {
		return common.Hash{}, err
	}
	hash := common.BytesToHash(data)
	if data != nil && hash == (common.Hash{}) {
		return common.Hash{}, errors.New("invalid zero canonical hash")
	}
	return hash, nil
}

// WriteCanonicalHash stores the hash assigned to a canonical block number.
func WriteCanonicalHash(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Put(headerHashKey(number), hash.Bytes()); err != nil {
		log.Crit("Failed to store number to hash mapping", "err", err)
	}
}

// DeleteCanonicalHash removes the number to hash canonical mapping.
func DeleteCanonicalHash(db ethdb.KeyValueWriter, number uint64) {
	if err := db.Delete(headerHashKey(number)); err != nil {
		log.Crit("Failed to delete number to hash mapping", "err", err)
	}
}

// ReadAllHashes retrieves all the hashes assigned to blocks at a certain heights,
// both canonical and reorged forks included.
func ReadAllHashes(db ethdb.Iteratee, number uint64) []common.Hash {
	prefix := headerKeyPrefix(number)

	hashes := make([]common.Hash, 0, 1)
	it := db.NewIterator(prefix, nil)
	defer it.Release()

	for it.Next() {
		if key := it.Key(); len(key) == len(prefix)+32 {
			hashes = append(hashes, common.BytesToHash(key[len(key)-32:]))
		}
	}
	return hashes
}

type NumberHash struct {
	Number uint64
	Hash   common.Hash
}

// ReadHeaderNumber returns the header number assigned to a hash.
func ReadHeaderNumber(db ethdb.KeyValueReader, hash common.Hash) (uint64, bool) {
	data, _ := db.Get(headerNumberKey(hash))
	if len(data) != 8 {
		return 0, false
	}
	number := binary.BigEndian.Uint64(data)
	return number, true
}

// WriteHeaderNumber stores the hash->number mapping.
func WriteHeaderNumber(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	key := headerNumberKey(hash)
	enc := encodeBlockNumber(number)
	if err := db.Put(key, enc); err != nil {
		log.Crit("Failed to store hash to number mapping", "err", err)
	}
}

// DeleteHeaderNumber removes hash->number mapping.
func DeleteHeaderNumber(db ethdb.KeyValueWriter, hash common.Hash) {
	if err := db.Delete(headerNumberKey(hash)); err != nil {
		log.Crit("Failed to delete hash to number mapping", "err", err)
	}
}

// ReadHeadHeaderHash retrieves the hash of the current canonical head header.
func ReadHeadHeaderHash(db ethdb.KeyValueReader) common.Hash {
	data, _ := db.Get(headHeaderKey)
	if len(data) == 0 {
		return common.Hash{}
	}
	return common.BytesToHash(data)
}

// WriteHeadHeaderHash stores the hash of the current canonical head header.
func WriteHeadHeaderHash(db ethdb.KeyValueWriter, hash common.Hash) {
	if err := db.Put(headHeaderKey, hash.Bytes()); err != nil {
		log.Crit("Failed to store last header's hash", "err", err)
	}
}

// ReadHeadBlockHash retrieves the hash of the current canonical head block.
func ReadHeadBlockHash(db ethdb.KeyValueReader) common.Hash {
	data, _ := db.Get(headBlockKey)
	if len(data) == 0 {
		return common.Hash{}
	}
	return common.BytesToHash(data)
}

// WriteHeadBlockHash stores the head block's hash.
func WriteHeadBlockHash(db ethdb.KeyValueWriter, hash common.Hash) {
	if err := db.Put(headBlockKey, hash.Bytes()); err != nil {
		log.Crit("Failed to store last block's hash", "err", err)
	}
}

// ReadHeadFastBlockHash retrieves the hash of the current fast-sync head block.
func ReadHeadFastBlockHash(db ethdb.KeyValueReader) common.Hash {
	data, _ := db.Get(headFastBlockKey)
	if len(data) == 0 {
		return common.Hash{}
	}
	return common.BytesToHash(data)
}

// WriteHeadFastBlockHash stores the hash of the current fast-sync head block.
func WriteHeadFastBlockHash(db ethdb.KeyValueWriter, hash common.Hash) {
	if err := db.Put(headFastBlockKey, hash.Bytes()); err != nil {
		log.Crit("Failed to store last fast block's hash", "err", err)
	}
}

// ReadFinalizedBlockHash retrieves the hash of the finalized block.
func ReadFinalizedBlockHash(db ethdb.KeyValueReader) common.Hash {
	data, _ := db.Get(headFinalizedBlockKey)
	if len(data) == 0 {
		return common.Hash{}
	}
	return common.BytesToHash(data)
}

// WriteFinalizedBlockHash stores the hash of the finalized block.
func WriteFinalizedBlockHash(db ethdb.KeyValueWriter, hash common.Hash) {
	if err := db.Put(headFinalizedBlockKey, hash.Bytes()); err != nil {
		log.Crit("Failed to store last finalized block's hash", "err", err)
	}
}

// ReadLastPivotNumber retrieves the number of the last pivot block. If the node
// has never attempted snap sync, the last pivot will always be nil. The marker
// is written during snap sync and never cleared, so that a rewind below the
// pivot can be detected.
func ReadLastPivotNumber(db ethdb.KeyValueReader) *uint64 {
	data, _ := db.Get(lastPivotKey)
	if len(data) == 0 {
		return nil
	}
	var pivot uint64
	if err := rlp.DecodeBytes(data, &pivot); err != nil {
		log.Error("Invalid pivot block number in database", "err", err)
		return nil
	}
	return &pivot
}

// WriteLastPivotNumber stores the number of the last pivot block.
func WriteLastPivotNumber(db ethdb.KeyValueWriter, pivot uint64) {
	enc, err := rlp.EncodeToBytes(pivot)
	if err != nil {
		log.Crit("Failed to encode pivot block number", "err", err)
	}
	if err := db.Put(lastPivotKey, enc); err != nil {
		log.Crit("Failed to store pivot block number", "err", err)
	}
}

// ReadTxIndexTail retrieves the number of oldest indexed block
// whose transaction indices has been indexed.
func ReadTxIndexTail(db ethdb.KeyValueReader) *uint64 {
	data, _ := db.Get(txIndexTailKey)
	if len(data) != 8 {
		return nil
	}
	number := binary.BigEndian.Uint64(data)
	return &number
}

// WriteTxIndexTail stores the number of oldest indexed block
// into database.
func WriteTxIndexTail(db ethdb.KeyValueWriter, number uint64) {
	if err := db.Put(txIndexTailKey, encodeBlockNumber(number)); err != nil {
		log.Crit("Failed to store the transaction index tail", "err", err)
	}
}

// DeleteTxIndexTail deletes the number of oldest indexed block
// from database.
func DeleteTxIndexTail(db ethdb.KeyValueWriter) {
	if err := db.Delete(txIndexTailKey); err != nil {
		log.Crit("Failed to delete the transaction index tail", "err", err)
	}
}

// ReadHeaderRange returns the rlp-encoded headers, starting at 'number', and going
// backwards towards genesis. This method assumes that the caller already has
// placed a cap on count, to prevent DoS issues.
// Since this method operates in head-towards-genesis mode, it will return an empty
// slice in case the head ('number') is missing. Hence, the caller must ensure that
// the head ('number') argument is actually an existing header.
//
// N.B: Since the input is a number, as opposed to a hash, it's implicit that
// this method only operates on canon headers.
func ReadHeaderRange(db ethdb.Reader, number uint64, count uint64) []rlp.RawValue {
	var rlpHeaders []rlp.RawValue
	if count == 0 {
		return rlpHeaders
	}
	i := number
	if count-1 > number {
		// It's ok to request block 0, 1 item
		count = number + 1
	}
	limit, _ := db.Ancients()
	// First read live blocks
	if i >= limit {
		// If we need to read live blocks, we need to figure out the hash first
		hash := ReadCanonicalHash(db, number)
		for ; i >= limit && count > 0; i-- {
			if data, _ := db.Get(headerKey(i, hash)); len(data) > 0 {
				rlpHeaders = append(rlpHeaders, data)
				// Get the parent hash for next query
				hash = types.HeaderParentHashFromRLP(data)
			} else {
				break // Maybe got moved to ancients
			}
			count--
		}
	}
	if count == 0 {
		return rlpHeaders
	}
	// read remaining from ancients, cap at 2M
	data, err := db.AncientRange(ChainFreezerHeaderTable, i+1-count, count, 2*1024*1024)
	if err != nil {
		log.Error("Failed to read headers from freezer", "err", err)
		return rlpHeaders
	}
	if uint64(len(data)) != count {
		log.Warn("Incomplete read of headers from freezer", "wanted", count, "read", len(data))
		return rlpHeaders
	}
	// The data is on the order [h, h+1, .., n] -- reordering needed
	for i := range data {
		rlpHeaders = append(rlpHeaders, data[len(data)-1-i])
	}
	return rlpHeaders
}

// ReadHeaderRLP retrieves a block header in its raw RLP database encoding.
func ReadHeaderRLP(db ethdb.Reader, hash common.Hash, number uint64) rlp.RawValue {
	var data []byte
	db.ReadAncients(func(reader ethdb.AncientReaderOp) error {
		// First try to look up the data in ancient database. Extra hash
		// comparison is necessary since ancient database only maintains
		// the canonical data.
		data, _ = reader.Ancient(ChainFreezerHeaderTable, number)
		if len(data) > 0 && crypto.Keccak256Hash(data) == hash {
			return nil
		}
		// If not, try reading from leveldb
		data, _ = db.Get(headerKey(number, hash))
		return nil
	})
	return data
}

// HasHeader verifies the existence of a block header corresponding to the hash.
func HasHeader(db ethdb.Reader, hash common.Hash, number uint64) bool {
	if isCanon(db, number, hash) {
		return true
	}
	if has, err := db.Has(headerKey(number, hash)); !has || err != nil {
		return false
	}
	return true
}

// ReadHeader retrieves the block header corresponding to the hash.
func ReadHeader(db ethdb.Reader, hash common.Hash, number uint64) *types.Header {
	data := ReadHeaderRLP(db, hash, number)
	if len(data) == 0 {
		return nil
	}
	header := new(types.Header)
	if err := rlp.DecodeBytes(data, header); err != nil {
		log.Error("Invalid block header RLP", "hash", hash, "err", err)
		return nil
	}
	return header
}

// WriteHeader stores a block header into the database and also stores the hash-
// to-number mapping.
func WriteHeader(db ethdb.KeyValueWriter, header *types.Header) {
	var (
		hash   = header.Hash()
		number = header.Number.Uint64()
	)
	// Write the hash -> number mapping
	WriteHeaderNumber(db, hash, number)

	// Write the encoded header
	data, err := rlp.EncodeToBytes(header)
	if err != nil {
		log.Crit("Failed to RLP encode header", "err", err)
	}
	key := headerKey(number, hash)
	if err := db.Put(key, data); err != nil {
		log.Crit("Failed to store header", "err", err)
	}
}

// DeleteHeader removes all block header data associated with a hash.
func DeleteHeader(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	deleteHeaderWithoutNumber(db, hash, number)
	if err := db.Delete(headerNumberKey(hash)); err != nil {
		log.Crit("Failed to delete hash to number mapping", "err", err)
	}
}

// deleteHeaderWithoutNumber removes only the block header but does not remove
// the hash to number mapping.
func deleteHeaderWithoutNumber(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Delete(headerKey(number, hash)); err != nil {
		log.Crit("Failed to delete header", "err", err)
	}
}

// isCanon is an internal utility method, to check whether the given number/hash
// is part of the ancient (canon) set.
func isCanon(reader ethdb.AncientReaderOp, number uint64, hash common.Hash) bool {
	h, err := reader.Ancient(ChainFreezerHashTable, number)
	if err != nil {
		return false
	}
	return bytes.Equal(h, hash[:])
}

// ReadBodyRLP retrieves the block body (transactions and uncles) in RLP encoding.
func ReadBodyRLP(db ethdb.Reader, hash common.Hash, number uint64) rlp.RawValue {
	// First try to look up the data in ancient database. Extra hash
	// comparison is necessary since ancient database only maintains
	// the canonical data.
	var data []byte
	db.ReadAncients(func(reader ethdb.AncientReaderOp) error {
		// Check if the data is in ancients
		if isCanon(reader, number, hash) {
			data, _ = reader.Ancient(ChainFreezerBodiesTable, number)
			return nil
		}
		// If not, try reading from leveldb
		data, _ = db.Get(blockBodyKey(number, hash))
		return nil
	})
	return data
}

// ReadCanonicalBodyRLP retrieves the block body (transactions and uncles) for the
// canonical block at number, in RLP encoding. Optionally it takes the block hash
// to avoid looking it up
func ReadCanonicalBodyRLP(db ethdb.Reader, number uint64, hash *common.Hash) rlp.RawValue {
	var data []byte
	db.ReadAncients(func(reader ethdb.AncientReaderOp) error {
		data, _ = reader.Ancient(ChainFreezerBodiesTable, number)
		if len(data) > 0 {
			return nil
		}
		// Block is not in ancients, read from leveldb by hash and number.
		if hash != nil {
			data, _ = db.Get(blockBodyKey(number, *hash))
		} else {
			// Note: ReadCanonicalHash cannot be used here because it also
			// calls ReadAncients internally.
			hashBytes, _ := db.Get(headerHashKey(number))
			data, _ = db.Get(blockBodyKey(number, common.BytesToHash(hashBytes)))
		}
		return nil
	})
	return data
}

// WriteBodyRLP stores an RLP encoded block body into the database.
func WriteBodyRLP(db ethdb.KeyValueWriter, hash common.Hash, number uint64, rlp rlp.RawValue) {
	if err := db.Put(blockBodyKey(number, hash), rlp); err != nil {
		log.Crit("Failed to store block body", "err", err)
	}
}

// HasBody verifies the existence of a block body corresponding to the hash.
func HasBody(db ethdb.Reader, hash common.Hash, number uint64) bool {
	if isCanon(db, number, hash) {
		return true
	}
	if has, err := db.Has(blockBodyKey(number, hash)); !has || err != nil {
		return false
	}
	return true
}

// ReadBody retrieves the block body corresponding to the hash.
func ReadBody(db ethdb.Reader, hash common.Hash, number uint64) *types.Body {
	data := ReadBodyRLP(db, hash, number)
	if len(data) == 0 {
		return nil
	}
	body := new(types.Body)
	if err := rlp.DecodeBytes(data, body); err != nil {
		log.Error("Invalid block body RLP", "hash", hash, "err", err)
		return nil
	}
	return body
}

// WriteBody stores a block body into the database.
func WriteBody(db ethdb.KeyValueWriter, hash common.Hash, number uint64, body *types.Body) {
	data, err := rlp.EncodeToBytes(body)
	if err != nil {
		log.Crit("Failed to RLP encode body", "err", err)
	}
	WriteBodyRLP(db, hash, number, data)
}

// DeleteBody removes all block body data associated with a hash.
func DeleteBody(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Delete(blockBodyKey(number, hash)); err != nil {
		log.Crit("Failed to delete block body", "err", err)
	}
}

// HasReceipts verifies the existence of all the transaction receipts belonging
// to a block.
func HasReceipts(db ethdb.Reader, hash common.Hash, number uint64) bool {
	if isCanon(db, number, hash) {
		return true
	}
	if has, err := db.Has(blockReceiptsKey(number, hash)); !has || err != nil {
		return false
	}
	return true
}

// ReadReceiptsRLP retrieves all the transaction receipts belonging to a block in RLP encoding.
func ReadReceiptsRLP(db ethdb.Reader, hash common.Hash, number uint64) rlp.RawValue {
	var data []byte
	db.ReadAncients(func(reader ethdb.AncientReaderOp) error {
		// Check if the data is in ancients
		if isCanon(reader, number, hash) {
			data, _ = reader.Ancient(ChainFreezerReceiptTable, number)
			return nil
		}
		// If not, try reading from leveldb
		data, _ = db.Get(blockReceiptsKey(number, hash))
		return nil
	})
	return data
}

// ReadCanonicalReceiptsRLP retrieves the receipts RLP for the canonical block at
// number, in RLP encoding. Optionally it takes the block hash to avoid looking it up.
func ReadCanonicalReceiptsRLP(db ethdb.Reader, number uint64, hash *common.Hash) rlp.RawValue {
	var data []byte
	db.ReadAncients(func(reader ethdb.AncientReaderOp) error {
		data, _ = reader.Ancient(ChainFreezerReceiptTable, number)
		if len(data) > 0 {
			return nil
		}
		// Block is not in ancients, read from leveldb by hash and number.
		if hash != nil {
			data, _ = db.Get(blockReceiptsKey(number, *hash))
		} else {
			// Note: ReadCanonicalHash cannot be used here because it also
			// calls ReadAncients internally.
			hashBytes, _ := db.Get(headerHashKey(number))
			data, _ = db.Get(blockReceiptsKey(number, common.BytesToHash(hashBytes)))
		}
		return nil
	})
	return data
}

// ReadRawReceipts retrieves all the transaction receipts belonging to a block.
// The receipt metadata fields and the Bloom are not guaranteed to be populated,
// so they should not be used. Use ReadReceipts instead if the metadata is needed.
func ReadRawReceipts(db ethdb.Reader, hash common.Hash, number uint64) types.Receipts {
	// Retrieve the flattened receipt slice
	data := ReadReceiptsRLP(db, hash, number)
	if len(data) == 0 {
		return nil
	}
	// Convert the receipts from their storage form to their internal representation
	storageReceipts := []*types.ReceiptForStorage{}
	if err := rlp.DecodeBytes(data, &storageReceipts); err != nil {
		log.Error("Invalid receipt array RLP", "hash", hash, "err", err)
		return nil
	}
	receipts := make(types.Receipts, len(storageReceipts))
	for i, storageReceipt := range storageReceipts {
		receipts[i] = (*types.Receipt)(storageReceipt)
	}
	return receipts
}

// SYSCOIN: ReadRawReceiptsFromKVWithError requires a readable receipt record
// for managed disconnect, which already refuses frozen blocks. Missing or
// corrupt receipts must not become a successful rollback without removed logs.
func ReadRawReceiptsFromKVWithError(db ethdb.KeyValueReader, hash common.Hash, number uint64) (types.Receipts, error) {
	data, err := db.Get(blockReceiptsKey(number, hash))
	if err != nil {
		return nil, err
	}
	var stored []*types.ReceiptForStorage
	if err := rlp.DecodeBytes(data, &stored); err != nil {
		return nil, err
	}
	receipts := make(types.Receipts, len(stored))
	for i, receipt := range stored {
		receipts[i] = (*types.Receipt)(receipt)
	}
	return receipts, nil
}

// ReadReceipts retrieves all the transaction receipts belonging to a block, including
// its corresponding metadata fields. If it is unable to populate these metadata
// fields then nil is returned.
//
// The current implementation populates these metadata fields by reading the receipts'
// corresponding block body, so if the block body is not found it will return nil even
// if the receipt itself is stored.
func ReadReceipts(db ethdb.Reader, hash common.Hash, number uint64, time uint64, config *params.ChainConfig) types.Receipts {
	// We're deriving many fields from the block body, retrieve beside the receipt
	receipts := ReadRawReceipts(db, hash, number)
	if receipts == nil {
		return nil
	}
	body := ReadBody(db, hash, number)
	if body == nil {
		log.Error("Missing body but have receipt", "hash", hash, "number", number)
		return nil
	}
	header := ReadHeader(db, hash, number)

	var baseFee *big.Int
	if header == nil {
		baseFee = big.NewInt(0)
	} else {
		baseFee = header.BaseFee
	}
	// Compute effective blob gas price.
	var blobGasPrice *big.Int
	if header != nil && header.ExcessBlobGas != nil {
		blobGasPrice = eip4844.CalcBlobFee(config, header)
	}
	if err := receipts.DeriveFields(config, hash, number, time, baseFee, blobGasPrice, body.Transactions); err != nil {
		log.Error("Failed to derive block receipts fields", "hash", hash, "number", number, "err", err)
		return nil
	}
	return receipts
}

// WriteReceipts stores all the transaction receipts belonging to a block.
func WriteReceipts(db ethdb.KeyValueWriter, hash common.Hash, number uint64, receipts types.Receipts) {
	// Convert the receipts into their storage form and serialize them
	storageReceipts := make([]*types.ReceiptForStorage, len(receipts))
	for i, receipt := range receipts {
		storageReceipts[i] = (*types.ReceiptForStorage)(receipt)
	}
	bytes, err := rlp.EncodeToBytes(storageReceipts)
	if err != nil {
		log.Crit("Failed to encode block receipts", "err", err)
	}
	// Store the flattened receipt slice
	if err := db.Put(blockReceiptsKey(number, hash), bytes); err != nil {
		log.Crit("Failed to store block receipts", "err", err)
	}
}

// WriteRawReceipts stores all the transaction receipts belonging to a block.
func WriteRawReceipts(db ethdb.KeyValueWriter, hash common.Hash, number uint64, receipts rlp.RawValue) {
	// Store the flattened receipt slice
	if err := db.Put(blockReceiptsKey(number, hash), receipts); err != nil {
		log.Crit("Failed to store block receipts", "err", err)
	}
}

// DeleteReceipts removes all receipt data associated with a block hash.
func DeleteReceipts(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Delete(blockReceiptsKey(number, hash)); err != nil {
		log.Crit("Failed to delete block receipts", "err", err)
	}
}

// HasAccessList verifies the existence of a block access list for a block.
func HasAccessList(db ethdb.Reader, hash common.Hash, number uint64) bool {
	has, _ := db.Has(accessListKey(number, hash))
	return has
}

// ReadAccessListRLP retrieves the RLP-encoded block access list for a block.
func ReadAccessListRLP(db ethdb.Reader, hash common.Hash, number uint64) rlp.RawValue {
	var data []byte
	db.ReadAncients(func(reader ethdb.AncientReaderOp) error {
		// Ancients maintain only canonical data. For a non-canonical hash at an
		// ancient height, fall back to the key-value store.
		if isCanon(reader, number, hash) {
			data, _ = reader.Ancient(ChainFreezerBALTable, number)
			if len(data) > 0 {
				return nil
			}
		}
		data, _ = db.Get(accessListKey(number, hash))
		return nil
	})
	return data
}

// ReadAccessList retrieves and decodes the block access list for a block.
func ReadAccessList(db ethdb.Reader, hash common.Hash, number uint64) *bal.BlockAccessList {
	data := ReadAccessListRLP(db, hash, number)
	if len(data) == 0 {
		return nil
	}
	b := new(bal.BlockAccessList)
	if err := rlp.DecodeBytes(data, b); err != nil {
		log.Error("Invalid BAL RLP", "hash", hash, "err", err)
		return nil
	}
	return b
}

// WriteAccessList RLP-encodes and stores a block access list in the active KV store.
func WriteAccessList(db ethdb.KeyValueWriter, hash common.Hash, number uint64, b *bal.BlockAccessList) {
	bytes, err := rlp.EncodeToBytes(b)
	if err != nil {
		log.Crit("Failed to encode BAL", "err", err)
	}
	WriteAccessListRLP(db, hash, number, bytes)
}

// WriteAccessListRLP stores a pre-encoded block access list in the active KV store.
func WriteAccessListRLP(db ethdb.KeyValueWriter, hash common.Hash, number uint64, encoded rlp.RawValue) {
	if err := db.Put(accessListKey(number, hash), encoded); err != nil {
		log.Crit("Failed to store BAL", "err", err)
	}
}

// DeleteAccessList removes a block access list from the active KV store.
func DeleteAccessList(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Delete(accessListKey(number, hash)); err != nil {
		log.Crit("Failed to delete BAL", "err", err)
	}
}

// ReceiptLogs is a barebone version of ReceiptForStorage which only keeps
// the list of logs. When decoding a stored receipt into this object we
// avoid creating the bloom filter.
type receiptLogs struct {
	Logs []*types.Log
}

// DecodeRLP implements rlp.Decoder.
func (r *receiptLogs) DecodeRLP(s *rlp.Stream) error {
	var rs types.ReceiptForStorage
	if err := rs.DecodeRLP(s); err != nil {
		return err
	}
	r.Logs = rs.Logs
	return nil
}

// ReadLogs retrieves the logs for all transactions in a block. In case
// receipts is not found, a nil is returned.
// Note: ReadLogs does not derive unstored log fields.
func ReadLogs(db ethdb.Reader, hash common.Hash, number uint64) [][]*types.Log {
	// Retrieve the flattened receipt slice
	data := ReadReceiptsRLP(db, hash, number)
	if len(data) == 0 {
		return nil
	}
	receipts := []*receiptLogs{}
	if err := rlp.DecodeBytes(data, &receipts); err != nil {
		log.Error("Invalid receipt array RLP", "hash", hash, "err", err)
		return nil
	}

	logs := make([][]*types.Log, len(receipts))
	for i, receipt := range receipts {
		logs[i] = receipt.Logs
	}
	return logs
}

// ReadBlock retrieves an entire block corresponding to the hash, assembling it
// back from the stored header and body. If either the header or body could not
// be retrieved nil is returned.
//
// Note, due to concurrent download of header and block body the header and thus
// canonical hash can be stored in the database but the body data not (yet).
func ReadBlock(db ethdb.Reader, hash common.Hash, number uint64) *types.Block {
	header := ReadHeader(db, hash, number)
	if header == nil {
		return nil
	}
	body := ReadBody(db, hash, number)
	if body == nil {
		return nil
	}
	block := types.NewBlockWithHeader(header).WithBody(*body)

	// Best-effort assembly of the block access list from the database.
	if header.BlockAccessListHash != nil {
		al := ReadAccessList(db, hash, number)
		block = block.WithAccessListUnsafe(al)
	}
	return block
}

// WriteBlock serializes a block into the database, header and body separately.
func WriteBlock(db ethdb.KeyValueWriter, block *types.Block) {
	hash, number := block.Hash(), block.NumberU64()
	WriteBody(db, hash, number, block.Body())
	WriteHeader(db, block.Header())

	if accessList := block.AccessList(); accessList != nil {
		WriteAccessList(db, hash, number, accessList)
	}
}

// WriteAncientBlocks writes entire block data into ancient store and returns the total written size.
func WriteAncientBlocks(db ethdb.AncientWriter, blocks []*types.Block, receipts []rlp.RawValue) (int64, error) {
	return db.ModifyAncients(func(op ethdb.AncientWriteOp) error {
		for i, block := range blocks {
			header := block.Header()
			if err := writeAncientBlock(op, block, header, receipts[i]); err != nil {
				return err
			}
		}
		return nil
	})
}

func writeAncientBlock(op ethdb.AncientWriteOp, block *types.Block, header *types.Header, receipts rlp.RawValue) error {
	num := block.NumberU64()
	if err := op.AppendRaw(ChainFreezerHashTable, num, block.Hash().Bytes()); err != nil {
		return fmt.Errorf("can't add block %d hash: %v", num, err)
	}
	if err := op.Append(ChainFreezerHeaderTable, num, header); err != nil {
		return fmt.Errorf("can't append block header %d: %v", num, err)
	}
	if err := op.Append(ChainFreezerBodiesTable, num, block.Body()); err != nil {
		return fmt.Errorf("can't append block body %d: %v", num, err)
	}
	if err := op.Append(ChainFreezerReceiptTable, num, receipts); err != nil {
		return fmt.Errorf("can't append block %d receipts: %v", num, err)
	}
	// Block access lists are only retrieved (best effort) for blocks close to
	// the head of the network chain; a nil entry is stored as the absence
	// placeholder for anything the network no longer serves.
	if list := block.AccessList(); list != nil {
		if err := op.Append(ChainFreezerBALTable, num, list); err != nil {
			return fmt.Errorf("can't append block %d bals: %v", num, err)
		}
	} else {
		if err := op.AppendRaw(ChainFreezerBALTable, num, nil); err != nil {
			return fmt.Errorf("can't append block %d bals: %v", num, err)
		}
	}
	return nil
}

// SYSCOIN
// Add or Update a mapping
func StoreNEVMAddress(db ethdb.KeyValueWriter, addr common.Address, height []byte) {
	if err := db.Put(nevmAddressKey(addr), height); err != nil {
		log.Crit("Failed to store nevmAddressKey", "err", err)
	}
}

// Remove a mapping
func RemoveNEVMAddress(db ethdb.KeyValueWriter, addr common.Address) {
	if err := db.Delete(nevmAddressKey(addr)); err != nil {
		log.Crit("Failed to store nevmAddressKey", "err", err)
	}
}

// Get height directly by address
func GetNEVMAddress(db ethdb.Reader, addr common.Address) []byte {
	data, err := db.Get(nevmAddressKey(addr))
	if err != nil {
		return []byte{}
	}
	if len(data) != 4 {
		return []byte{}
	}
	return data
}

func WriteSYSHash(db ethdb.KeyValueWriter, sysBlockhash string, n uint64) {
	if err := db.Put(blockNumToSysKey(n), []byte(sysBlockhash)); err != nil {
		log.Crit("Failed to store blockNumToSysKey", "err", err)
	}
}

func DeleteSYSHash(db ethdb.KeyValueWriter, n uint64) {
	if err := db.Delete(blockNumToSysKey(n)); err != nil {
		log.Crit("Failed to delete blockNumToSysKey", "err", err)
	}
}

func ReadDataHashesRLP(db ethdb.Reader, number uint64) rlp.RawValue {
	var data []byte
	data, _ = db.Get(dataHashesKey(number))
	return data
}

// SYSCOIN: Data-hash membership is consensus-visible through a precompile. Keep the
// canonical database authoritative; an in-memory cache must never extend membership.
const (
	dataHashIndexVersion = byte(1)
	dataHashIndexSize    = 17 // version + indexed head + retained-history floor
)

type dataHashIndexState struct {
	head         uint64
	historyFloor uint64
}

type dataHashIndexReader interface {
	ethdb.Reader
	ethdb.Iteratee
}

func readDataHashIndexState(db ethdb.KeyValueReader) (dataHashIndexState, bool, error) {
	exists, err := db.Has(dataHashIndexStateKey)
	if err != nil {
		return dataHashIndexState{}, false, err
	}
	if !exists {
		return dataHashIndexState{}, false, nil
	}
	data, err := db.Get(dataHashIndexStateKey)
	if err != nil {
		return dataHashIndexState{}, false, err
	}
	if len(data) != dataHashIndexSize {
		return dataHashIndexState{}, false, fmt.Errorf("invalid data-hash index state size %d", len(data))
	}
	if data[0] != dataHashIndexVersion {
		return dataHashIndexState{}, false, fmt.Errorf("unsupported data-hash index version %d", data[0])
	}
	return dataHashIndexState{
		head:         binary.BigEndian.Uint64(data[1:9]),
		historyFloor: binary.BigEndian.Uint64(data[9:17]),
	}, true, nil
}

func writeDataHashIndexState(db ethdb.KeyValueWriter, state dataHashIndexState) error {
	data := make([]byte, dataHashIndexSize)
	data[0] = dataHashIndexVersion
	binary.BigEndian.PutUint64(data[1:9], state.head)
	binary.BigEndian.PutUint64(data[9:17], state.historyFloor)
	return db.Put(dataHashIndexStateKey, data)
}

func dataHashWindowStart(head uint64) uint64 {
	// Genesis is never delivered through NEVMBlockConnect and cannot contain a
	// data-hash journal. At head DataBlockLimit it is therefore harmless that the
	// arithmetic window starts at block 1 while pruning begins on the next block.
	if head >= DataBlockLimit {
		return head - DataBlockLimit + 1
	}
	return 0
}

// Hashes are binary strings so the same bytes identify a journal entry and its
// refcount. Ordinary hashes keep their original RLP and database keys. Receipts
// retain the wire tag, even if the digest also appears as an ordinary DA hash.
type dataHashJournal []string

func validPoDAEntry(entry string) bool {
	return len(entry) == common.HashLength || (len(entry) == common.HashLength+1 && entry[0] == wire.NativeProofReceipt)
}

func proofEntry(hash common.Hash) string {
	return string([]byte{wire.NativeProofReceipt}) + string(hash[:])
}

// Refcounts and journals keep their original keys. Historical lookups need
// fixed-width prefixes so a 32-byte DA hash cannot prefix a tagged receipt.
func podaHeightPrefix(entry string) []byte {
	if len(entry) == common.HashLength {
		return podaKey("\x00" + entry)
	}
	return podaKey(entry)
}

func (entries dataHashJournal) indexHeights(db ethdb.KeyValueWriter, number uint64, remove bool) error {
	for _, entry := range entries {
		key := binary.BigEndian.AppendUint64(podaHeightPrefix(entry), number)
		if remove {
			if err := db.Delete(key); err != nil {
				return err
			}
		} else if err := db.Put(key, []byte{1}); err != nil {
			return err
		}
	}
	return nil
}

func (entries dataHashJournal) ordinary() []*common.Hash {
	var hashes []*common.Hash
	for _, entry := range entries {
		if len(entry) == common.HashLength {
			hash := common.Hash([]byte(entry))
			hashes = append(hashes, &hash)
		}
	}
	return hashes
}

func readDataHashesWithCompleteness(db ethdb.Reader, number uint64, required bool) (dataHashJournal, error) {
	data, err := db.Get(dataHashesKey(number))
	if errors.Is(err, ethdb.ErrKeyNotFound) {
		if required {
			return nil, fmt.Errorf("missing data-hash journal at block %d; rebuild from canonical Syscoin block data", number)
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var hashes dataHashJournal
	if err := rlp.DecodeBytes(data, &hashes); err != nil {
		return nil, fmt.Errorf("invalid data-hash array RLP at block %d: %w", number, err)
	}
	for i, hash := range hashes {
		if !validPoDAEntry(hash) {
			return nil, fmt.Errorf("invalid data hash at block %d index %d", number, i)
		}
	}
	return hashes, nil
}

// SYSCOIN: only genesis is known to be empty without a Core journal. This
// holds for legacy databases too, where a lost record is indistinguishable
// from a height at which no record was written.
func readCompleteDataHashes(db ethdb.Reader, number uint64) (dataHashJournal, error) {
	hashes, err := readDataHashesWithCompleteness(db, number, number != 0)
	if err == nil && number == 0 && len(hashes) != 0 {
		return nil, fmt.Errorf("unexpected data-hash journal entries at genesis")
	}
	return hashes, err
}

// ReadRawDataHashes retrieves all the data hashes belonging to a block.
func ReadRawDataHashes(db ethdb.Reader, number uint64) []*common.Hash {
	hashes, err := readDataHashesWithCompleteness(db, number, false)
	if err != nil {
		log.Error("Failed to read block data hashes", "number", number, "err", err)
		return nil
	}
	return hashes.ordinary()
}

func writeDataHashJournal(db ethdb.KeyValueWriter, number uint64, hashes dataHashJournal) error {
	encoded, err := rlp.EncodeToBytes(hashes)
	if err != nil {
		return err
	}
	return db.Put(dataHashesKey(number), encoded)
}

func readDataHashRefCount(db ethdb.KeyValueReader, hash common.Hash) (uint64, error) {
	return readPoDARefCount(db, dataHashKey(hash))
}

func readPoDARefCount(db ethdb.KeyValueReader, key []byte) (uint64, error) {
	// SYSCOIN: one lookup keeps expiry/disconnect from racing a prior Has check.
	data, err := db.Get(key)
	if errors.Is(err, ethdb.ErrKeyNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if len(data) != 8 {
		return 0, fmt.Errorf("invalid data-hash refcount length %d", len(data))
	}
	count := binary.BigEndian.Uint64(data)
	if count == 0 {
		return 0, fmt.Errorf("zero data-hash refcount")
	}
	return count, nil
}

type dataHashDelta struct{ add, remove uint64 }

func collectDataHashDeltas(deltas map[string]dataHashDelta, hashes dataHashJournal, add bool) error {
	for _, hash := range hashes {
		delta := deltas[hash]
		counter := &delta.remove
		if add {
			counter = &delta.add
		}
		if *counter == ^uint64(0) {
			return fmt.Errorf("data-hash delta overflow for %x", hash)
		}
		*counter = *counter + 1
		deltas[hash] = delta
	}
	return nil
}

func applyDataHashDeltas(dbw ethdb.KeyValueWriter, dbr ethdb.KeyValueReader, deltas map[string]dataHashDelta) error {
	for hash, delta := range deltas {
		count, err := readPoDARefCount(dbr, podaKey(hash))
		if err != nil {
			return fmt.Errorf("read data-hash refcount %x: %w", hash, err)
		}
		if delta.remove > count {
			return fmt.Errorf("data-hash refcount underflow for %x", hash)
		}
		count -= delta.remove
		if ^uint64(0)-count < delta.add {
			return fmt.Errorf("data-hash refcount overflow for %x", hash)
		}
		count += delta.add
		if count == 0 {
			if err := dbw.Delete(podaKey(hash)); err != nil {
				return err
			}
			continue
		}
		var encoded [8]byte
		binary.BigEndian.PutUint64(encoded[:], count)
		if err := dbw.Put(podaKey(hash), encoded[:]); err != nil {
			return err
		}
	}
	return nil
}

// RebuildDataHashIndex reconstructs consensus-visible membership from the
// retained per-height journal. Callers commit dbw atomically with any head move.
func RebuildDataHashIndex(dbw ethdb.KeyValueWriter, dbr dataHashIndexReader, head uint64) error {
	state, initialized, err := readDataHashIndexState(dbr)
	if err != nil {
		return err
	}
	if initialized && head > state.head {
		return fmt.Errorf("data-hash index trails canonical head: indexed=%d canonical=%d", state.head, head)
	}
	start := dataHashWindowStart(head)
	if head == 0 {
		// Resetting to genesis is always reconstructable: genesis cannot carry
		// NEVM data hashes, and subsequent Core connects rebuild the journal.
		state.historyFloor = 0
	} else if !initialized {
		state.historyFloor = start
	} else if start < state.historyFloor {
		return fmt.Errorf("data-hash history unavailable: requested window starts at %d, retained floor is %d", start, state.historyFloor)
	}

	iterator := dbr.NewIterator(dataHashKeyPrefix, nil)
	for iterator.Next() {
		key := iterator.Key()
		entry := key[len(dataHashKeyPrefix):]
		height := len(entry) == 1+common.HashLength+8 && (entry[0] == 0 || entry[0] == wire.NativeProofReceipt)
		if validPoDAEntry(string(entry)) || height {
			if err := dbw.Delete(bytes.Clone(key)); err != nil {
				iterator.Release()
				return err
			}
		}
	}
	if err := iterator.Error(); err != nil {
		iterator.Release()
		return err
	}
	iterator.Release()

	counts := make(map[string]uint64)
	for number := state.historyFloor; ; number++ {
		hashes, err := readCompleteDataHashes(dbr, number)
		if err != nil {
			return err
		}
		if err := hashes.indexHeights(dbw, number, false); err != nil {
			return err
		}
		if number < start {
			continue
		}
		for _, hash := range hashes {
			if counts[hash] == ^uint64(0) {
				return fmt.Errorf("data-hash refcount overflow for %x", hash)
			}
			counts[hash]++
		}
		if number == head {
			break
		}
	}
	for hash, count := range counts {
		var encoded [8]byte
		binary.BigEndian.PutUint64(encoded[:], count)
		if err := dbw.Put(podaKey(hash), encoded[:]); err != nil {
			return err
		}
	}
	state.head = head
	return writeDataHashIndexState(dbw, state)
}

// EnsureDataHashIndex atomically migrates or repairs the index at node startup.
func EnsureDataHashIndex(db ethdb.Database, head uint64) error {
	batch := db.NewBatch()
	if err := RebuildDataHashIndex(batch, db, head); err != nil {
		return err
	}
	return batch.Write()
}

// SYSCOIN: WriteDataHashes stages the canonical DA append. The caller must
// discard its batch on error so the index and the paired head advance together.
func WriteDataHashes(dbw ethdb.KeyValueWriter, dbr ethdb.Reader, n uint64, hashes []*common.Hash, proofs ...*common.Hash) error {
	state, initialized, err := readDataHashIndexState(dbr)
	if err != nil {
		return err
	}
	if !initialized {
		return fmt.Errorf("data-hash index is not initialized")
	}
	dataHashes := make(dataHashJournal, 0, len(hashes)+len(proofs))
	for i, hash := range hashes {
		if hash == nil {
			return fmt.Errorf("nil data hash at index %d", i)
		}
		dataHashes = append(dataHashes, string(hash[:]))
	}
	for i, proof := range proofs {
		if proof == nil {
			return fmt.Errorf("nil proof receipt at index %d", i)
		}
		dataHashes = append(dataHashes, proofEntry(*proof))
	}
	deltas := make(map[string]dataHashDelta)
	switch {
	case n == state.head:
		previous, err := readCompleteDataHashes(dbr, n)
		if err != nil {
			return err
		}
		// SYSCOIN: only an exact retry is idempotent. A replacement must first
		// disconnect the old canonical height and then append its new pairing.
		if !slices.Equal(previous, dataHashes) {
			return fmt.Errorf("conflicting data-hash retry at height %d", n)
		}
		return nil
	case state.head != ^uint64(0) && n == state.head+1:
		if n > DataBlockLimit {
			expired, err := readCompleteDataHashes(dbr, n-DataBlockLimit)
			if err != nil {
				return err
			}
			if err := collectDataHashDeltas(deltas, expired, false); err != nil {
				return err
			}
		}
		if n > 2*DataBlockLimit {
			oldest := n - 2*DataBlockLimit
			if state.historyFloor <= oldest {
				retired, err := readCompleteDataHashes(dbr, oldest)
				if err != nil {
					return err
				}
				if err := retired.indexHeights(dbw, oldest, true); err != nil {
					return err
				}
				state.historyFloor = oldest + 1
			}
			if err := dbw.Delete(dataHashesKey(oldest)); err != nil {
				return err
			}
		}
		state.head = n
	default:
		return fmt.Errorf("non-sequential data-hash write: indexed head=%d write=%d", state.head, n)
	}
	if err := collectDataHashDeltas(deltas, dataHashes, true); err != nil {
		return err
	}
	if err := dataHashes.indexHeights(dbw, n, false); err != nil {
		return err
	}
	if err := writeDataHashJournal(dbw, n, dataHashes); err != nil {
		return err
	}
	if err := applyDataHashDeltas(dbw, dbr, deltas); err != nil {
		return err
	}
	return writeDataHashIndexState(dbw, state)
}

func deleteDataHashes(dbw ethdb.KeyValueWriter, dbr ethdb.Reader, n uint64) ([]*common.Hash, error) {
	state, initialized, err := readDataHashIndexState(dbr)
	if err != nil {
		return nil, err
	}
	if !initialized {
		return nil, fmt.Errorf("data-hash index is not initialized")
	}
	if n == 0 || n != state.head {
		return nil, fmt.Errorf("non-tail data-hash delete: indexed head=%d delete=%d", state.head, n)
	}
	removed, err := readCompleteDataHashes(dbr, n)
	if err != nil {
		return nil, err
	}
	deltas := make(map[string]dataHashDelta)
	if err := collectDataHashDeltas(deltas, removed, false); err != nil {
		return nil, err
	}
	if n > DataBlockLimit {
		restoredNumber := n - DataBlockLimit
		if restoredNumber < state.historyFloor {
			return nil, fmt.Errorf("data-hash history unavailable at block %d (retained floor %d); resync required", restoredNumber, state.historyFloor)
		}
		restored, err := readCompleteDataHashes(dbr, restoredNumber)
		if err != nil {
			return nil, err
		}
		if err := collectDataHashDeltas(deltas, restored, true); err != nil {
			return nil, err
		}
	}
	if err := removed.indexHeights(dbw, n, true); err != nil {
		return nil, err
	}
	if err := dbw.Delete(dataHashesKey(n)); err != nil {
		return nil, err
	}
	if err := applyDataHashDeltas(dbw, dbr, deltas); err != nil {
		return nil, err
	}
	state.head--
	if err := writeDataHashIndexState(dbw, state); err != nil {
		return nil, err
	}
	return removed.ordinary(), nil
}

func DeleteDataHashes(dbw ethdb.KeyValueWriter, dbr ethdb.Reader, n uint64) []*common.Hash {
	hashes, err := TryDeleteDataHashes(dbw, dbr, n)
	if err != nil {
		log.Crit("Failed to roll back data-hash index", "number", n, "err", err)
	}
	return hashes
}

// SYSCOIN: TryDeleteDataHashes applies a tail rollback to dbw and returns
// recoverable history or database errors. Callers may pass an uncommitted batch
// to preflight the rollback before moving the canonical head.
func TryDeleteDataHashes(dbw ethdb.KeyValueWriter, dbr ethdb.Reader, n uint64) ([]*common.Hash, error) {
	return deleteDataHashes(dbw, dbr, n)
}

// DeleteDataHashesJournal removes a disconnected height before a full index rebuild.
func DeleteDataHashesJournal(dbw ethdb.KeyValueWriter, n uint64) {
	if err := dbw.Delete(dataHashesKey(n)); err != nil {
		log.Crit("Failed to delete data-hash journal", "number", n, "err", err)
	}
}
func ReadSYSHash(db ethdb.Reader, n uint64) []byte {
	data, err := db.Get(blockNumToSysKey(n))
	if data == nil || err != nil {
		return []byte{}
	}
	return data
}

// SYSCOIN
// BTC checkpoint index helpers.
func ReadBTCCheckpointLastIndex(db ethdb.Reader) uint64 {
	data, err := db.Get(btcCheckpointLastKey)
	if data == nil || err != nil || len(data) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(data)
}
func WriteBTCCheckpointLastIndex(db ethdb.KeyValueWriter, idx uint64) {
	var enc [8]byte
	binary.BigEndian.PutUint64(enc[:], idx)
	if err := db.Put(btcCheckpointLastKey, enc[:]); err != nil {
		log.Crit("Failed to store btcCheckpointLastKey", "err", err)
	}
}
func ReadBTCCheckpointIndexByHash(db ethdb.Reader, btcHash common.Hash) uint64 {
	data, err := db.Get(btcCheckpointH2IKey(btcHash))
	if data == nil || err != nil || len(data) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(data)
}
func WriteBTCCheckpointIndexByHash(db ethdb.KeyValueWriter, btcHash common.Hash, idx uint64) {
	var enc [8]byte
	binary.BigEndian.PutUint64(enc[:], idx)
	if err := db.Put(btcCheckpointH2IKey(btcHash), enc[:]); err != nil {
		log.Crit("Failed to store btcCheckpointH2IKey", "err", err)
	}
}
func DeleteBTCCheckpointIndexByHash(db ethdb.KeyValueWriter, btcHash common.Hash) {
	if err := db.Delete(btcCheckpointH2IKey(btcHash)); err != nil {
		log.Crit("Failed to delete btcCheckpointH2IKey", "err", err)
	}
}
func ReadBTCCheckpointHashByIndex(db ethdb.Reader, idx uint64) []byte {
	data, err := db.Get(btcCheckpointI2HKey(idx))
	if data == nil || err != nil {
		return []byte{}
	}
	return data
}
func WriteBTCCheckpointHashByIndex(db ethdb.KeyValueWriter, idx uint64, btcHash common.Hash) {
	if err := db.Put(btcCheckpointI2HKey(idx), btcHash.Bytes()); err != nil {
		log.Crit("Failed to store btcCheckpointI2HKey", "err", err)
	}
}
func DeleteBTCCheckpointHashByIndex(db ethdb.KeyValueWriter, idx uint64) {
	if err := db.Delete(btcCheckpointI2HKey(idx)); err != nil {
		log.Crit("Failed to delete btcCheckpointI2HKey", "err", err)
	}
}
func ReadBTCCheckpointIndexByBlockNumber(db ethdb.Reader, n uint64) uint64 {
	data, err := db.Get(blockNumToBtcCheckpointIndexKey(n))
	if data == nil || err != nil || len(data) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(data)
}
func WriteBTCCheckpointIndexByBlockNumber(db ethdb.KeyValueWriter, n uint64, idx uint64) {
	var enc [8]byte
	binary.BigEndian.PutUint64(enc[:], idx)
	if err := db.Put(blockNumToBtcCheckpointIndexKey(n), enc[:]); err != nil {
		log.Crit("Failed to store blockNumToBtcCheckpointIndexKey", "err", err)
	}
}
func DeleteBTCCheckpointIndexByBlockNumber(db ethdb.KeyValueWriter, n uint64) {
	if err := db.Delete(blockNumToBtcCheckpointIndexKey(n)); err != nil {
		log.Crit("Failed to delete blockNumToBtcCheckpointIndexKey", "err", err)
	}
}
func ReadDataHash(db ethdb.Reader, hash common.Hash) []byte {
	count, err := readDataHashRefCount(db, hash)
	if err != nil {
		// SYSCOIN: this result feeds a consensus-visible precompile. Corrupt or
		// mixed-schema state must stop the node, not be interpreted as absence.
		log.Crit("Failed to read data-hash refcount", "hash", hash, "err", err)
	}
	if count == 0 {
		return []byte{}
	}
	return hash.Bytes()
}

// WriteAncientHeaderChain writes the supplied headers along with nil block
// bodies and receipts into the ancient store. It's supposed to be used for
// storing chain segment before the chain cutoff.
func WriteAncientHeaderChain(db ethdb.AncientWriter, headers []*types.Header) (int64, error) {
	return db.ModifyAncients(func(op ethdb.AncientWriteOp) error {
		for _, header := range headers {
			num := header.Number.Uint64()
			if err := op.AppendRaw(ChainFreezerHashTable, num, header.Hash().Bytes()); err != nil {
				return fmt.Errorf("can't add block %d hash: %v", num, err)
			}
			if err := op.Append(ChainFreezerHeaderTable, num, header); err != nil {
				return fmt.Errorf("can't append block header %d: %v", num, err)
			}
			if err := op.AppendRaw(ChainFreezerBodiesTable, num, nil); err != nil {
				return fmt.Errorf("can't append block body %d: %v", num, err)
			}
			if err := op.AppendRaw(ChainFreezerReceiptTable, num, nil); err != nil {
				return fmt.Errorf("can't append block %d receipts: %v", num, err)
			}
			// The assumption is held that BAL of ancient block is no longer available
			// (it may still reachable, but it's not worthwhile to even retrieve it
			// from the network). A nil entry is stored in the BAL table as the absence
			// placeholder.
			if err := op.AppendRaw(ChainFreezerBALTable, num, nil); err != nil {
				return fmt.Errorf("can't append block %d bals: %v", num, err)
			}
		}
		return nil
	})
}

// DeleteBlock removes all block data associated with a hash.
func DeleteBlock(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	DeleteReceipts(db, hash, number)
	DeleteHeader(db, hash, number)
	DeleteBody(db, hash, number)
	DeleteAccessList(db, hash, number)
}

// DeleteBlockWithoutNumber removes all block data associated with a hash, except
// the hash to number mapping.
func DeleteBlockWithoutNumber(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	DeleteReceipts(db, hash, number)
	deleteHeaderWithoutNumber(db, hash, number)
	DeleteBody(db, hash, number)
	DeleteAccessList(db, hash, number)
}

const badBlockToKeep = 10

type badBlock struct {
	Header *types.Header
	Body   *types.Body

	// Detail is optional and trailing, so that bad blocks reported by other
	// clients, which carry none of it, still decode cleanly. It is populated for
	// blocks that were built locally but then failed to re-import (a
	// build-vs-import inconsistency), to aid debugging.
	Detail *ExecutionDetail `rlp:"optional"`
}

// ExecutionDetail records the execution details when a local block is produced.
type ExecutionDetail struct {
	// AccessList is the EIP-7928 block-level access list attached to the block.
	AccessList *bal.BlockAccessList

	// Receipts are the receipts produced during local block building.
	Receipts []*types.ReceiptForStorage

	// Reason is the error that made the block fail to re-import.
	Reason string

	// Reverted holds the transactions that were executed during local block
	// building but then reverted (excluded from the block), with the index
	// each was assigned. They allow the build process to be fully replayed.
	Reverted []*RevertedTx
}

// RevertedTx records a transaction that was executed during local block building
// but then reverted (and excluded from the block), along with the index it was
// assigned when tried.
type RevertedTx struct {
	Index uint32
	Tx    *types.Transaction
}

// toBlock reconstructs the stored block, re-attaching the access list if present.
func (b *badBlock) toBlock() *types.Block {
	block := types.NewBlockWithHeader(b.Header)
	if b.Body != nil {
		block = block.WithBody(*b.Body)
	}
	if b.Detail != nil && b.Detail.AccessList != nil && len(*b.Detail.AccessList) > 0 {
		block = block.WithAccessListUnsafe(b.Detail.AccessList)
	}
	return block
}

// readBadBlocks decodes the stored list of bad blocks, returning nil if the list
// is absent or cannot be decoded.
func readBadBlocks(db ethdb.Reader) []*badBlock {
	blob, err := db.Get(badBlockKey)
	if err != nil {
		return nil
	}
	var badBlocks []*badBlock
	if err := rlp.DecodeBytes(blob, &badBlocks); err != nil {
		return nil
	}
	return badBlocks
}

// ReadBadBlock retrieves the bad block with the corresponding block hash.
func ReadBadBlock(db ethdb.Reader, hash common.Hash) *types.Block {
	for _, bad := range readBadBlocks(db) {
		if bad.Header.Hash() == hash {
			return bad.toBlock()
		}
	}
	return nil
}

// ReadAllBadBlocks retrieves all the bad blocks in the database.
// All returned blocks are sorted in reverse order by number.
func ReadAllBadBlocks(db ethdb.Reader) []*types.Block {
	var blocks []*types.Block
	for _, bad := range readBadBlocks(db) {
		blocks = append(blocks, bad.toBlock())
	}
	return blocks
}

// ReadAllBadBlocksWithDetails retrieves all bad blocks together with the raw
// execution detail recorded for each, in the same order as ReadAllBadBlocks. The
// detail is nil for blocks that carry none. It is returned unpacked so callers
// can transport it verbatim, which BadBlockDetails cannot express.
func ReadAllBadBlocksWithDetails(db ethdb.Reader) ([]*types.Block, []*ExecutionDetail) {
	var (
		blocks  []*types.Block
		details []*ExecutionDetail
	)
	for _, bad := range readBadBlocks(db) {
		blocks = append(blocks, bad.toBlock())
		details = append(details, bad.Detail)
	}
	return blocks, details
}

// BadBlockDetails carries a bad block together with any locally-built receipts,
// access list and failure reason recorded alongside it.
type BadBlockDetails struct {
	Block    *types.Block   // block as stored (carries the access list if present)
	Receipts types.Receipts // receipts from local block building, nil if not recorded
	Reason   string         // reason the block failed to re-import, empty if not recorded
	Reverted []*RevertedTx  // txs tried-and-reverted during local build, nil if not recorded
}

// ReadBadBlockWithDetails retrieves a bad block along with the extra debugging
// information recorded for build-vs-import mismatches. Returns nil if not found.
func ReadBadBlockWithDetails(db ethdb.Reader, hash common.Hash) *BadBlockDetails {
	for _, bad := range readBadBlocks(db) {
		if bad.Header.Hash() == hash {
			detail := bad.Detail
			if detail == nil {
				detail = new(ExecutionDetail)
			}
			var receipts types.Receipts
			if len(detail.Receipts) > 0 {
				receipts = make(types.Receipts, len(detail.Receipts))
				for i, r := range detail.Receipts {
					receipts[i] = (*types.Receipt)(r)
				}
			}
			return &BadBlockDetails{
				Block:    bad.toBlock(),
				Receipts: receipts,
				Reason:   detail.Reason,
				Reverted: detail.Reverted,
			}
		}
	}
	return nil
}

// WriteBadBlock serializes the bad block into the database. If the cumulated
// bad blocks exceeds the limitation, the oldest will be dropped.
// SYSCOIN: Preserve the original validation error and any existing entries
// if the diagnostic store is unavailable.
func WriteBadBlock(db ethdb.KeyValueStore, block *types.Block) error {
	return writeBadBlock(db, block, nil)
}

// WriteBadBlockWithDetails serializes a bad block into the database together with
// the execution detail recorded for it, which may be nil for blocks that carry
// none.
func WriteBadBlockWithDetails(db ethdb.KeyValueStore, block *types.Block, detail *ExecutionDetail) {
	if err := writeBadBlock(db, block, detail); err != nil {
		log.Warn("Failed to save bad block", "hash", block.Hash(), "err", err)
	}
}

// SYSCOIN: allow the importing caller to report diagnostic failures separately.
func writeBadBlock(db ethdb.KeyValueStore, block *types.Block, detail *ExecutionDetail) error {
	blob, err := db.Get(badBlockKey)
	var badBlocks []*badBlock
	if err == nil {
		if err := rlp.DecodeBytes(blob, &badBlocks); err != nil {
			return fmt.Errorf("decode old bad blocks: %w", err)
		}
	} else if !errors.Is(err, ethdb.ErrKeyNotFound) {
		return fmt.Errorf("load old bad blocks: %w", err)
	}
	for _, b := range badBlocks {
		if b.Header.Number.Uint64() == block.NumberU64() && b.Header.Hash() == block.Hash() {
			log.Info("Skip duplicated bad block", "number", block.NumberU64(), "hash", block.Hash())
			return nil
		}
	}
	// A block's access list is not part of its RLP encoding, so the
	// detail is the only place it survives.
	if detail == nil && block.AccessList() != nil {
		detail = &ExecutionDetail{
			AccessList: block.AccessList(),
		}
	}
	badBlocks = append(badBlocks, &badBlock{
		Header: block.Header(),
		Body:   block.Body(),
		Detail: detail,
	})
	slices.SortFunc(badBlocks, func(a, b *badBlock) int {
		// Note: sorting in descending number order.
		return -a.Header.Number.Cmp(b.Header.Number)
	})
	if len(badBlocks) > badBlockToKeep {
		badBlocks = badBlocks[:badBlockToKeep]
	}
	data, err := rlp.EncodeToBytes(badBlocks)
	if err != nil {
		return fmt.Errorf("encode bad blocks: %w", err)
	}
	return db.Put(badBlockKey, data)
}

// ReadHeadHeader returns the current canonical head header.
func ReadHeadHeader(db ethdb.Reader) *types.Header {
	headHeaderHash := ReadHeadHeaderHash(db)
	if headHeaderHash == (common.Hash{}) {
		return nil
	}
	headHeaderNumber, ok := ReadHeaderNumber(db, headHeaderHash)
	if !ok {
		return nil
	}
	return ReadHeader(db, headHeaderHash, headHeaderNumber)
}

// ReadHeadBlock returns the current canonical head block.
func ReadHeadBlock(db ethdb.Reader) *types.Block {
	headBlockHash := ReadHeadBlockHash(db)
	if headBlockHash == (common.Hash{}) {
		return nil
	}
	headBlockNumber, ok := ReadHeaderNumber(db, headBlockHash)
	if !ok {
		return nil
	}
	return ReadBlock(db, headBlockHash, headBlockNumber)
}
