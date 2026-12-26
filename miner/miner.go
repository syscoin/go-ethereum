// Copyright 2014 The go-ethereum Authors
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

// Package miner implements Ethereum block creation and mining.
package miner

import (
	"context"
	"fmt"
	"math/big"
	"sync"
	"sync/atomic" // SYSCOIN
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

// Backend wraps all methods required for mining. Only full node is capable
// to offer all the functions here.
type Backend interface {
	BlockChain() *core.BlockChain
	TxPool() *txpool.TxPool
}

// Config is the configuration parameters of mining.
type Config struct {
	Etherbase           common.Address `toml:"-"`          // Deprecated
	PendingFeeRecipient common.Address `toml:"-"`          // Address for pending block rewards.
	ExtraData           hexutil.Bytes  `toml:",omitempty"` // Block extra data set by the miner
	GasCeil             uint64         // Target gas ceiling for mined blocks.
	GasPrice            *big.Int       // Minimum gas price for mining a transaction
	Recommit            time.Duration  // The time interval for miner to re-create mining work.
	MaxBlobsPerBlock    int            // Maximum number of blobs per block (0 for unset uses protocol default)
}

// DefaultConfig contains default settings for miner.
var DefaultConfig = Config{
	// SYSCOIN
	GasCeil:  16_000_000,
	GasPrice: big.NewInt(10000 * params.Wei),

	// The default recommit time is chosen as two seconds since
	// consensus-layer usually will wait a half slot of time(6s)
	// for payload generation. It should be enough for Geth to
	// run 3 rounds.
	Recommit: 2 * time.Second,
}

// Miner is the main object which takes care of submitting new work to consensus
// engine and gathering the sealing result.
type Miner struct {
	confMu      sync.RWMutex // The lock used to protect the config fields: GasCeil, GasTip and Extradata
	config      *Config
	chainConfig *params.ChainConfig
	engine      consensus.Engine
	txpool      *txpool.TxPool
	prio        []common.Address // A list of senders to prioritize
	chain       *core.BlockChain
	pending     *pending
	pendingMu   sync.Mutex // Lock protects the pending block
	// SYSCOIN: refuse new pending work while shutdown drains admitted callers.
	pendingStopped atomic.Bool
}

// New creates a new miner with provided config.
func New(eth Backend, config Config, engine consensus.Engine) *Miner {
	return &Miner{
		config:      &config,
		chainConfig: eth.BlockChain().Config(),
		engine:      engine,
		txpool:      eth.TxPool(),
		chain:       eth.BlockChain(),
		pending:     &pending{},
	}
}

// Pending returns the currently pending block and associated receipts, logs
// and statedb. The returned values can be nil in case the pending block is
// not initialized.
func (miner *Miner) Pending() (*types.Block, types.Receipts, *state.StateDB) {
	// SYSCOIN: include StateDB.Copy in the lifetime protected by StopPending.
	miner.pendingMu.Lock()
	defer miner.pendingMu.Unlock()
	if miner.pendingStopped.Load() {
		return nil, nil, nil
	}
	pending := miner.getPending()
	if pending == nil {
		return nil, nil, nil
	}
	return pending.block, pending.receipts, pending.stateDB.Copy()
}

// SYSCOIN: StopPending refuses new pending work and waits for admitted callers
// before their execution dependencies are closed. It is safe to call repeatedly.
func (miner *Miner) StopPending() {
	miner.pendingStopped.Store(true)
	miner.pendingMu.Lock()
	miner.pendingMu.Unlock()
}

// SetExtra sets the content used to initialize the block extra field.
func (miner *Miner) SetExtra(extra []byte) error {
	if uint64(len(extra)) > params.MaximumExtraDataSize {
		return fmt.Errorf("extra exceeds max length. %d > %v", len(extra), params.MaximumExtraDataSize)
	}
	miner.confMu.Lock()
	miner.config.ExtraData = extra
	miner.confMu.Unlock()
	return nil
}

// SetPrioAddresses sets a list of addresses to prioritize for transaction inclusion.
func (miner *Miner) SetPrioAddresses(prio []common.Address) {
	miner.confMu.Lock()
	miner.prio = prio
	miner.confMu.Unlock()
}

// SetGasCeil sets the gaslimit to strive for when mining blocks post 1559.
// For pre-1559 blocks, it sets the ceiling.
func (miner *Miner) SetGasCeil(ceil uint64) {
	miner.confMu.Lock()
	miner.config.GasCeil = ceil
	miner.confMu.Unlock()
}

// SetGasTip sets the minimum gas tip for inclusion.
func (miner *Miner) SetGasTip(tip *big.Int) error {
	miner.confMu.Lock()
	miner.config.GasPrice = tip
	miner.confMu.Unlock()
	return nil
}

// BuildPayload builds the payload according to the provided parameters.
func (miner *Miner) BuildPayload(ctx context.Context, args *BuildPayloadArgs, witness bool) (*Payload, error) {
	return miner.buildPayload(ctx, args, witness)
}

// getPending retrieves the pending block based on the current head block.
// The result might be nil if pending generation is failed.
// SYSCOIN: the caller holds pendingMu through copying the returned state.
func (miner *Miner) getPending() *newPayloadResult {
	// SYSCOIN: bind derived pending state to its metadata before parent selection.
	checkMetadata := miner.chain.BeginSyscoinMetadataRead()
	header := miner.chain.CurrentHeader()
	if cached := miner.pending.resolve(header.Hash()); cached != nil {
		return cached
	}
	var (
		timestamp   = uint64(time.Now().Unix())
		childNumber = new(big.Int).Add(header.Number, big.NewInt(1))
		withdrawal  types.Withdrawals
		slotNum     *uint64
	)
	// prepareWork raises the timestamp to parent+1 when the local clock is
	// behind the head. Do it here too, so the fork rules match the block.
	if header.Time >= timestamp {
		timestamp = header.Time + 1
	}
	// SYSCOIN: NEVM has no consensus-layer withdrawals.
	if !miner.chainConfig.IsSyscoin(childNumber) && miner.chainConfig.IsShanghai(childNumber, timestamp) {
		withdrawal = []*types.Withdrawal{}
	}
	// Post-Amsterdam, prepareWork requires a slot number (EIP-7843). The pending
	// block is synthetic and has no canonical slot, so derive one from the parent
	// when available and fall back to zero otherwise.
	if miner.chainConfig.IsAmsterdam(childNumber, timestamp) {
		var n uint64
		if header.SlotNumber != nil {
			n = *header.SlotNumber + 1
		}
		slotNum = &n
	}
	ret := miner.generateWork(context.Background(),
		&generateParams{
			timestamp:   timestamp,
			forceTime:   false,
			parentHash:  header.Hash(),
			coinbase:    miner.config.PendingFeeRecipient,
			random:      common.Hash{},
			withdrawals: withdrawal,
			beaconRoot:  nil,
			slotNum:     slotNum,
			noTxs:       false,
		}, false) // we will never make a witness for a pending block
	if ret.err != nil {
		return nil
	}
	// SYSCOIN: a build spanning a publication must be retried, not cached.
	if checkMetadata() != nil {
		return nil
	}
	miner.pending.update(header.Hash(), ret, checkMetadata)
	return ret
}
