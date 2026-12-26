// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Compare Pali Frame execution against the saved zkSYS receipts.
package vm

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
)

// Replay the VM portion of the signed Pali fixture. The fee callback models
// only the reservation state charge and nonce. No fee ledger is exercised.
func TestNEVMFramePali(t *testing.T) {
	dir := os.Getenv("PALI_FRAME_VM_FIXTURES")
	if dir == "" {
		t.Skip("requires Pali offline cases and mapped receipts")
	}
	for _, name := range []string{"compact-paid", "stateless-paid", "birth-compact-paid", "birth-stateless-paid"} {
		t.Run(name, func(t *testing.T) {
			var input struct {
				ChainID int64
				Alloc   map[common.Address]struct {
					Code    hexutil.Bytes
					Nonce   hexutil.Uint64
					Storage map[string]string
				}
				Wallet struct {
					Raw                        hexutil.Bytes
					SigningHash, ID, NextOwner common.Hash
					Token                      common.Address
					Amount                     string
				}
				Slot struct{ Recipient common.Hash }
			}
			var expected struct {
				TransactionHash common.Hash
				FrameReceipts   []types.FrameReceipt
			}
			for kind, into := range map[string]any{"cases": &input, "mapped": &expected} {
				body, err := os.ReadFile(filepath.Join(dir, kind, name+".json"))
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(body, into); err != nil {
					t.Fatal(err)
				}
			}
			var tx types.Transaction
			if err := tx.UnmarshalBinary(input.Wallet.Raw); err != nil {
				t.Fatal(err)
			}
			f := tx.FrameTx()
			if f == nil || tx.FrameSigningHash() != input.Wallet.SigningHash || tx.Hash() != input.Wallet.ID || tx.Hash() != expected.TransactionHash || f.ChainID.Cmp(big.NewInt(input.ChainID)) != 0 || len(expected.FrameReceipts) != len(f.Frames) {
				t.Fatal("transaction identity")
			}
			evm, _, db := newFrameVM(t)
			evm.chainConfig.ChainID = big.NewInt(input.ChainID)
			for address, account := range input.Alloc {
				db.SetCode(address, account.Code, tracing.CodeChangeGenesis)
				db.SetNonce(address, uint64(account.Nonce), tracing.NonceChangeGenesis)
				for slot, v := range account.Storage {
					db.SetState(address, common.HexToHash(slot), common.HexToHash(v))
				}
			}
			db.Finalise(evm.chainRules)
			if db.GetNonce(f.Sender) != f.Nonce {
				t.Fatal("pre-transaction nonce")
			}
			for addr := range evm.precompiles {
				db.AddAddressToAccessList(addr)
			}
			db.AddAddressToAccessList(f.Sender)
			c := NewFrameContext(f, tx.FrameSigningHash())
			evm.SetFrameContext(c)
			c.OnPay = func(payer common.Address) error {
				// CREATE2 in a preceding frame already advances a new proxy to nonce 1.
				if payer != f.Sender || !c.useStateGas(2*66*1530) {
					return ErrExecutionReverted
				}
				db.SetNonce(f.Sender, db.GetNonce(f.Sender)+1, tracing.NonceChangeEoACall)
				return nil
			}
			for i, frame := range f.Frames {
				caller, target := c.Begin(i), c.target(i)
				var left GasBudget
				start := len(db.CurrentTxLogs())
				if frame.Mode == types.FrameModeProof {
					if target != common.HexToAddress("0x102") || !VerifySHRINCSFrame(frame.Data, c.signingHash, frame.ExecutionGas) {
						t.Fatal("proof")
					}
					digest := common.Hash(frame.Data[32:64])
					if digest == (common.Hash{}) {
						digest = c.signingHash
					}
					c.Claims[FrameClaim{common.BytesToHash(target[:]), common.Hash(frame.Data[:32]), digest}] = true
				} else {
					entry := uint64(100)
					if !db.AddressInAccessList(target) {
						entry = 3000
						db.AddAddressToAccessList(target)
					}
					if frame.ExecutionGas < entry {
						t.Fatal("insufficient target access gas")
					}
					var err error
					var out []byte
					if frame.Mode == types.FrameModeVerify {
						out, left, err = evm.StaticCall(caller, target, frame.Data, NewGasBudget(frame.ExecutionGas-entry, 0))
					} else {
						if frame.Mode == types.FrameModeSender && (!c.SenderApproved || c.Payer == nil) {
							t.Fatal("missing approval")
						}
						out, left, err = evm.Call(caller, target, frame.Data, NewGasBudget(frame.ExecutionGas-entry, 0), uint256.MustFromBig(frame.Value))
					}
					if err != nil {
						t.Fatalf("frame %d output %x err %v", i, out, err)
					}
				}
				c.Status[i] = FrameStatus{1, frame.ExecutionGas - left.ExecutionGas, frame.StateGas - c.StateGasLeft}
				logs := db.CurrentTxLogs()[start:]
				want := expected.FrameReceipts[i]
				if want.Status != 1 || len(logs) != len(want.Logs) {
					t.Fatalf("frame %d status or logs", i)
				}
				for j, l := range logs {
					match := want.Logs[j]
					if l.Address != match.Address || !slices.Equal(l.Topics, match.Topics) || !bytes.Equal(l.Data, match.Data) {
						t.Fatalf("frame %d log %d", i, j)
					}
				}
			}
			for i, status := range c.Status {
				want := expected.FrameReceipts[i].GasUsed
				if status.Execution != want.Execution || c.NetState(i) != want.State {
					t.Errorf("frame %d execution %d/%d state %d/%d", i, status.Execution, want.Execution, c.NetState(i), want.State)
				}
			}
			amount, ok := new(big.Int).SetString(input.Wallet.Amount, 10)
			if !ok || !c.SenderApproved || c.Payer == nil || db.GetNonce(f.Sender) != 2 || db.GetState(f.Sender, common.Hash{}) != input.Wallet.NextOwner || db.GetState(input.Wallet.Token, input.Slot.Recipient) != common.BigToHash(amount) {
				t.Fatal("rotation or transfer")
			}
		})
	}
}
