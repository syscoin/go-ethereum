// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: exercise signed Pali envelopes through the in-process RPC.

package ethapi

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/holiman/uint256"
)

type frameSimulationBackend struct {
	frameSubmitBackend
	header         *types.Header
	base           *state.StateDB
	gasCap         uint64
	reorg, changed bool
}

func (b *frameSimulationBackend) RPCGasCap() uint64 { return b.gasCap }

func (b *frameSimulationBackend) Engine() consensus.Engine { return ethash.NewFaker() }

func (b *frameSimulationBackend) StateAndHeaderByNumberOrHash(_ context.Context, block rpc.BlockNumberOrHash) (*state.StateDB, *types.Header, error) {
	if hash, ok := block.Hash(); ok && (!block.RequireCanonical || hash != b.header.Hash()) {
		return nil, nil, errors.New("noncanonical lookup")
	}
	return b.base, b.header, nil
}

func (b *frameSimulationBackend) HeaderByNumber(_ context.Context, n rpc.BlockNumber) (*types.Header, error) {
	if b.reorg || n != rpc.BlockNumber(b.header.Number.Int64()) {
		return nil, nil
	}
	return b.header, nil
}

func (b *frameSimulationBackend) BeginSyscoinMetadataRead() func() error {
	return func() error {
		if b.changed {
			return core.ErrSyscoinMetadataChanged
		}
		return nil
	}
}

func (b *frameSimulationBackend) GetEVM(_ context.Context, db *state.StateDB, _ *types.Header, cfg *vm.Config, block *vm.BlockContext) *vm.EVM {
	return vm.NewEVM(*block, db, b.cfg, *cfg)
}

func TestSimulateFrameTransaction(t *testing.T) {
	for _, network := range []*params.ChainConfig{params.SyscoinChainConfig, params.TanenbaumChainConfig} {
		t.Run(network.ChainID.String(), func(t *testing.T) {
			cfg := *network
			cfg.NEVMFramesBlock = new(big.Int).Add(cfg.VaultMigrationBlock, big.NewInt(10))
			data, err := os.ReadFile("../../core/testdata/nevm-frames/nevm-" + network.ChainID.String() + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var w struct {
				Sender, Factory, Implementation, Recipient common.Address
				FactoryCode, ImplementationCode            hexutil.Bytes
				InitialBalance                             string
				Transactions                               []struct {
					Raw  hexutil.Bytes
					TxID common.Hash
				}
			}
			if err := json.Unmarshal(data, &w); err != nil {
				t.Fatal(err)
			}
			birth := w.Transactions[0]
			var tx types.Transaction
			if err := tx.UnmarshalBinary(birth.Raw); err != nil {
				t.Fatal(err)
			}
			db, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
			if err != nil {
				t.Fatal(err)
			}
			funds := uint256.MustFromDecimal(w.InitialBalance)
			db.SetBalance(w.Sender, funds, tracing.BalanceIncreaseGenesisBalance)
			db.SetCode(w.Factory, w.FactoryCode, tracing.CodeChangeGenesis)
			db.SetCode(w.Implementation, w.ImplementationCode, tracing.CodeChangeGenesis)
			header := &types.Header{Number: cfg.NEVMFramesBlock, BaseFee: big.NewInt(1e9), GasLimit: 30_000_000, Difficulty: new(big.Int), Time: 1790000101}
			b := &frameSimulationBackend{base: db, header: header, gasCap: tx.Gas()}
			b.cfg = &cfg
			api := NewBlockChainAPI(b)
			server := rpc.NewServer()
			defer server.Stop()
			if err := server.RegisterName("eth", api); err != nil {
				t.Fatal(err)
			}
			client := rpc.DialInProc(server)
			defer client.Close()
			anchor := rpc.BlockNumberOrHashWithHash(header.Hash(), true)
			// Both simulations must start with an undeployed account. The
			// recipient either logs CALLER as its only topic or reverts.
			for _, test := range []struct {
				code   string
				status uint64
				logs   int
			}{
				{"335f5fa100", 1, 1}, {"5f5ffd", 0, 0},
			} {
				db.SetCode(w.Recipient, common.FromHex(test.code), tracing.CodeChangeGenesis)
				var raw json.RawMessage
				if err := client.Call(&raw, "eth_simulateFrameTransaction", birth.Raw, anchor); err != nil {
					t.Fatal(err)
				}
				var r types.Receipt
				if err := json.Unmarshal(raw, &r); err != nil {
					t.Fatal(err)
				}
				var extra struct {
					Simulated bool
					From      common.Address
				}
				if err := json.Unmarshal(raw, &extra); err != nil {
					t.Fatal(err)
				}
				if !extra.Simulated || extra.From != w.Sender || r.Type != types.FrameTxType || r.TxHash != birth.TxID ||
					r.BlockHash != header.Hash() || r.BlockNumber == nil || r.BlockNumber.Cmp(header.Number) != 0 ||
					r.Payer == nil || *r.Payer != w.Sender || r.GasUsed == 0 || r.FrameFeePaid == nil || r.FrameFeePaid.Sign() == 0 ||
					r.Status != test.status || len(r.Logs) != test.logs {
					t.Fatalf("incorrect simulation: %s", raw)
				}
				if err := r.ValidateFrameResults(&tx); err != nil {
					t.Fatal(err)
				}
				if last := r.FrameReceipts[len(r.FrameReceipts)-1]; last.Status != test.status || len(last.Logs) != test.logs {
					t.Fatalf("wrong paid call result: %+v", last)
				}
				if test.logs != 0 {
					l := r.Logs[0]
					if l.Address != w.Recipient || len(l.Topics) != 1 || l.Topics[0] != common.BytesToHash(w.Sender[:]) ||
						l.BlockHash != header.Hash() || l.TxHash != birth.TxID {
						t.Fatalf("wrong simulated sender or log identity: %+v", l)
					}
				}
				if b.sentTx != nil || db.GetNonce(w.Sender) != 0 || db.GetCodeSize(w.Sender) != 0 ||
					!db.GetBalance(w.Sender).Eq(funds) || len(db.Logs()) != 0 {
					t.Fatal("simulation submitted or mutated canonical state")
				}
			}
			expectError := func(raw hexutil.Bytes, selector rpc.BlockNumberOrHash, want error) {
				t.Helper()
				got, err := api.SimulateFrameTransaction(t.Context(), raw, selector)
				if got != nil || err == nil || want != nil && !errors.Is(err, want) {
					t.Fatalf("got result %v, error %v; expected error %v", got, err, want)
				}
			}
			f := tx.FrameTx()
			f.Frames[0].Data[len(f.Frames[0].Data)-1] ^= 1
			bad, err := types.NewTx(f).MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			expectError(bad, anchor, core.ErrFrameAuthorization)
			expectError(w.Transactions[1].Raw, anchor, core.ErrNonceTooHigh)
			expectError(birth.Raw, rpc.BlockNumberOrHashWithNumber(rpc.PendingBlockNumber), nil)
			expectError(hexutil.Bytes{2}, anchor, nil)
			db.SetBalance(w.Sender, new(uint256.Int), tracing.BalanceChangeUnspecified)
			expectError(birth.Raw, anchor, core.ErrFrameAuthorization)
			db.SetBalance(w.Sender, funds, tracing.BalanceChangeUnspecified)
			b.gasCap = tx.Gas() - 1
			expectError(birth.Raw, anchor, nil)
			b.gasCap = tx.Gas()
			b.cap = 1e-10
			expectError(birth.Raw, anchor, nil)
			b.cap = 0
			b.reorg = true
			expectError(birth.Raw, anchor, nil)
			b.reorg, b.changed = false, true
			expectError(birth.Raw, anchor, core.ErrSyscoinMetadataChanged)
			b.changed = false
			number := rpc.BlockNumberOrHashWithNumber(rpc.BlockNumber(header.Number.Int64()))
			header.BaseFee = big.NewInt(1e18)
			expectError(birth.Raw, number, types.ErrGasFeeCapTooLow)
			header.BaseFee = big.NewInt(1e9)
			header.GasLimit = tx.Gas() - 1
			expectError(birth.Raw, number, core.ErrGasLimitReached)
			header.GasLimit = 30_000_000
			cfg.ChainID = params.TanenbaumChainConfig.ChainID
			if network == params.TanenbaumChainConfig {
				cfg.ChainID = params.SyscoinChainConfig.ChainID
			}
			expectError(birth.Raw, anchor, types.ErrInvalidChainId)
			cfg.ChainID = network.ChainID
			cfg.NEVMFramesBlock = nil
			expectError(birth.Raw, anchor, core.ErrTxTypeNotSupported)
		})
	}
}
