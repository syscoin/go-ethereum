// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Exercise the activated vault view through the UUPS proxy.
package vm

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

type frameVaultFixture struct {
	Proxy, Implementation, Sender                common.Address
	ProxyCode, ImplementationCode, Data, Request hexutil.Bytes
	Storage                                      map[common.Hash]common.Hash
	Value                                        string
	Log                                          struct {
		Data   hexutil.Bytes
		Topics []common.Hash
	}
	ERC20 struct {
		TokenAddress                                 common.Address
		TokenCode, Data                              hexutil.Bytes
		TokenStorage                                 map[common.Hash]common.Hash
		BalanceSlot, VaultBalanceSlot, AllowanceSlot common.Hash
		Logs                                         []struct {
			Address common.Address
			Topics  []common.Hash
			Data    hexutil.Bytes
		}
	}
}

func (f *frameVaultFixture) amount() *uint256.Int {
	return uint256.MustFromDecimal(f.Value)
}

// This is the Hardhat proxy's post-cutover state. Exercise the deployed code
// and actual delegatecall rather than simulating a vault's response to a word.
func frameVaultVM(t *testing.T, profile *params.ChainConfig, sponsored bool) (*EVM, *FrameContext, *state.StateDB, *frameVaultFixture) {
	t.Helper()
	return frameVaultSetup(t, profile, sponsored, false)
}

func frameVaultSetup(t *testing.T, profile *params.ChainConfig, sponsored, tokenDeposit bool) (*EVM, *FrameContext, *state.StateDB, *frameVaultFixture) {
	t.Helper()
	var f frameVaultFixture
	data, err := os.ReadFile("testdata/frame_vault_proxy.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	evm, _, db := newFrameVM(t)
	// Use the proxy at its original fixture address for ABI checks and at
	// the configured V2 address in the two synthetic NEVM block profiles.
	cfg := *params.SyscoinChainConfig
	cfg.VaultManagerV2 = f.Proxy
	if profile != nil {
		cfg = *profile
		f.Proxy = cfg.VaultManagerV2
	}
	cfg.NEVMFramesBlock = cfg.VaultMigrationBlock
	block := evm.Context
	block.BlockNumber = cfg.NEVMFramesBlock
	evm = NewEVM(block, db, &cfg, Config{})
	t.Cleanup(evm.Release)
	if !evm.chainRules.IsNEVMFrames {
		t.Fatal("missing activation")
	}

	db.SetCode(f.Proxy, f.ProxyCode, tracing.CodeChangeGenesis)
	db.SetCode(f.Implementation, f.ImplementationCode, tracing.CodeChangeGenesis)
	for k, v := range f.Storage {
		db.SetState(f.Proxy, k, v)
	}
	payer := f.Sender
	frames := []types.Frame{{Mode: types.FrameModeVerify, Flags: types.FrameApproveExecution | types.FrameApprovePayment, ExecutionGas: 100000}}
	if sponsored {
		payer = common.Address{19: 0xf1}
		frames[0].Flags = types.FrameApproveExecution
		frames = append(frames, types.Frame{Mode: types.FrameModeVerify, Flags: types.FrameApprovePayment, Target: &payer, ExecutionGas: 100000})
		db.SetCode(payer, common.FromHex("60015f5faa"), tracing.CodeChangeGenesis)
	}
	// SYSCOIN: model the lookup here. The integration suite signs and
	// executes the complete native proof and Pali verifier.
	db.SetCode(f.Sender, append(common.FromHex("6008b06001610102b450"), byte(PUSH1), frames[0].Flags, byte(PUSH0), byte(PUSH0), byte(APPROVE)), tracing.CodeChangeGenesis)
	budget := uint64(500000)
	if tokenDeposit {
		token := f.ERC20
		db.SetCode(token.TokenAddress, token.TokenCode, tracing.CodeChangeGenesis)
		for k, v := range token.TokenStorage {
			db.SetState(token.TokenAddress, k, v)
		}
		budget = 2000000
		f.Data, f.Value = token.Data, "0"
	}
	db.SetBalance(f.Sender, f.amount(), tracing.BalanceChangeUnspecified)
	db.Finalise(evm.chainRules)
	db.Prepare(evm.chainRules, f.Sender, block.Coinbase, nil, ActivePrecompiles(evm.chainRules), nil)
	db.AddAddressToAccessList(f.Proxy)
	frames = append(frames, types.Frame{Mode: types.FrameModeSender, Target: &f.Proxy, Data: slices.Clone(f.Data), Value: f.amount().ToBig(), ExecutionGas: budget, StateGas: budget})
	tx := &types.FrameTx{Sender: f.Sender, Frames: frames, ChainID: cfg.ChainID}
	c := NewFrameContext(tx, common.Hash{31: 9})
	c.Claims[FrameClaim{Verifier: common.BytesToHash(SHRINCSProofAddress[:]), Key: common.Hash{31: 1}, Message: c.signingHash}] = true
	evm.SetFrameContext(c)
	c.OnPay = func(addr common.Address) error { return nil }
	for i := 0; i < len(frames)-1; i++ {
		if _, _, err := evm.StaticCall(c.Begin(i), c.target(i), nil, NewGasBudget(100000, 0)); err != nil {
			t.Fatal("approval", err)
		}
	}
	if !c.SenderApproved || c.Payer == nil || *c.Payer != payer {
		t.Fatal("wrong approval")
	}
	c.Begin(len(frames) - 1)
	return evm, c, db, &f
}

func TestNEVMFrameDepositFork(t *testing.T) {
	for _, profile := range []*params.ChainConfig{params.SyscoinChainConfig, params.TanenbaumChainConfig} {
		cfg := *profile
		at := new(big.Int).Add(cfg.VaultMigrationBlock, big.NewInt(1))
		cfg.NEVMFramesBlock = at
		if ActivePrecompiledContracts(cfg.Rules(cfg.VaultMigrationBlock, false, 0))[frameDepositAddress] != nil ||
			ActivePrecompiledContracts(cfg.Rules(at, false, 0))[frameDepositAddress] == nil {
			t.Fatalf("wrong 0x68 activation on %s", cfg.ChainID)
		}
	}
	receipt := common.Address{19: 0x67}
	for _, proof := range []bool{false, true} {
		for _, active := range []bool{false, true, false} {
			rules := params.Rules{IsNexus: true, IsProofReceipt: proof, IsNEVMFrames: active}
			addresses := ActivePrecompiles(rules)
			contracts := ActivePrecompiledContracts(rules)
			if _, ok := precompileCacheKey(contracts[frameDepositAddress], make([]byte, 128)); ok {
				t.Fatal("0x68 authority depends on the active invocation")
			}
			if slices.Contains(addresses, frameDepositAddress) != active || (contracts[frameDepositAddress] != nil) != active ||
				slices.Contains(addresses, receipt) != proof || (contracts[receipt] != nil) != proof ||
				len(contracts) != len(addresses) {
				t.Fatal("wrong precompiles", active, proof)
			}
		}
	}
}

func TestNEVMFrameDepositProxy(t *testing.T) {
	for _, profile := range []*params.ChainConfig{params.SyscoinChainConfig, params.TanenbaumChainConfig} {
		for _, sponsored := range []bool{false, true} {
			evm, c, db, f := frameVaultVM(t, profile, sponsored)
			out, left, err := evm.Call(f.Sender, f.Proxy, f.Data, NewGasBudget(500000, 0), f.amount())
			if err != nil || !bytes.Equal(out, common.LeftPadBytes([]byte{1}, 32)) || 500000-left.ExecutionGas != 27620 || 500000-c.StateGasLeft != frameSlotStateGas {
				t.Fatalf("proxy %v output %x execution %d state %d", err, out, 500000-left.ExecutionGas, 500000-c.StateGasLeft)
			}
			logs := db.CurrentTxLogs()
			if len(logs) != 2 || logs[0].Address != frameNativeToken || logs[1].Address != f.Proxy ||
				!slices.Equal(logs[1].Topics, f.Log.Topics) || !bytes.Equal(logs[1].Data, f.Log.Data) ||
				!db.GetBalance(f.Sender).IsZero() || !db.GetBalance(f.Proxy).Eq(f.amount()) {
				t.Fatal("unexpected transfer or event", logs)
			}
			t.Logf("chain=%v sponsored=%t execution (excluding entry)=%d state=%d", profile.ChainID, sponsored, 500000-left.ExecutionGas, 500000-c.StateGasLeft)
		}
	}
}

// A six-decimal ERC-20 credits 1,000,000 allocation units for 10,000
// raw units. The sender attaches no native SYS to the approved vault call.
func TestNEVMFrameDepositToken(t *testing.T) {
	for _, sponsored := range []bool{false, true} {
		evm, _, db, f := frameVaultSetup(t, nil, sponsored, true)
		token := f.ERC20
		out, _, err := evm.Call(f.Sender, f.Proxy, f.Data, NewGasBudget(2000000, 0), f.amount())
		if err != nil || !bytes.Equal(out, common.LeftPadBytes([]byte{1}, 32)) {
			t.Fatalf("token deposit %v output %x", err, out)
		}
		if db.GetState(token.TokenAddress, token.BalanceSlot) != (common.Hash{}) ||
			db.GetState(token.TokenAddress, token.AllowanceSlot) != (common.Hash{}) ||
			db.GetState(token.TokenAddress, token.VaultBalanceSlot) != common.BigToHash(big.NewInt(10000)) ||
			!db.GetBalance(f.Proxy).IsZero() || !db.GetBalance(f.Sender).Eq(f.amount()) {
			t.Fatal("unexpected token or SYS balance")
		}
		logs := db.CurrentTxLogs()
		if len(logs) != 3 || len(logs) != len(token.Logs) {
			t.Fatalf("expected registry, transfer and payment events, got %d", len(logs))
		}
		for i, want := range token.Logs {
			if logs[i].Address != want.Address || !slices.Equal(logs[i].Topics, want.Topics) || !bytes.Equal(logs[i].Data, want.Data) {
				t.Fatalf("token event %d differs", i)
			}
		}
	}
}

func TestNEVMFrameDepositRejected(t *testing.T) {
	for name, alter := range map[string]func(*EVM, *FrameContext, *frameVaultFixture){
		"without context": func(e *EVM, c *FrameContext, f *frameVaultFixture) { e.SetFrameContext(nil) },
		"before migration": func(e *EVM, c *FrameContext, f *frameVaultFixture) {
			e.chainConfig.VaultMigrationBlock = new(big.Int).Add(e.Context.BlockNumber, big.NewInt(1))
		},
		"other vault":           func(e *EVM, c *FrameContext, f *frameVaultFixture) { e.chainConfig.VaultManagerV2 = f.Implementation },
		"without native claim":  func(e *EVM, c *FrameContext, f *frameVaultFixture) { c.nativeApproval = false },
		"without authorization": func(e *EVM, c *FrameContext, f *frameVaultFixture) { c.SenderApproved = false },
		"without payment":       func(e *EVM, c *FrameContext, f *frameVaultFixture) { c.Payer = nil },
		"other sender":          func(e *EVM, c *FrameContext, f *frameVaultFixture) { c.tx.Sender = f.Implementation },
		"default mode":          func(e *EVM, c *FrameContext, f *frameVaultFixture) { c.tx.Frames[1].Mode = types.FrameModeDefault },
		"other target":          func(e *EVM, c *FrameContext, f *frameVaultFixture) { c.tx.Frames[1].Target = nil },
		"other value":           func(e *EVM, c *FrameContext, f *frameVaultFixture) { c.tx.Frames[1].Value = big.NewInt(1) },
		"other data":            func(e *EVM, c *FrameContext, f *frameVaultFixture) { c.tx.Frames[1].Data[131] ^= 1 },
		"earlier target":        func(e *EVM, c *FrameContext, f *frameVaultFixture) { c.tx.Frames[0].Target = &f.Proxy },
		"future target": func(e *EVM, c *FrameContext, f *frameVaultFixture) {
			c.tx.Frames = append(c.tx.Frames, types.Frame{Mode: types.FrameModeDefault, Target: &f.Proxy})
		},
	} {
		t.Run(name, func(t *testing.T) {
			evm, c, db, f := frameVaultVM(t, nil, false)
			alter(evm, c, f)
			out, _, err := evm.Call(f.Sender, f.Proxy, f.Data, NewGasBudget(500000, 0), f.amount())
			if !errors.Is(err, ErrExecutionReverted) || !bytes.Contains(out, []byte("Approved Frame deposit required")) ||
				len(db.CurrentTxLogs()) != 0 || !db.GetBalance(f.Proxy).IsZero() || !db.GetBalance(f.Sender).Eq(f.amount()) || c.StateGasLeft != 500000 {
				t.Fatalf("invalid deposit result %v %x", err, out)
			}
		})
	}
}

func TestNEVMFrameDepositABI(t *testing.T) {
	evm, _, _, f := frameVaultVM(t, nil, false)
	parent := NewContract(f.Sender, f.Proxy, f.amount(), NewGasBudget(100000, 0), nil)
	parent.Input = f.Data
	parent.frameVaultEntry = true
	bound := frameDeposit{evm: evm, parent: parent}
	input := slices.Clone(f.Request)
	verdict := func(data []byte, want byte) {
		t.Helper()
		out, err := bound.Run(data)
		if err != nil || !bytes.Equal(out, common.LeftPadBytes([]byte{want}, 32)) {
			t.Fatal("unexpected verdict", out, err)
		}
	}
	verdict(input, 1)
	if bound.RequiredGas(input) != 500 {
		t.Fatal("unexpected deposit gas")
	}
	verdict(input[:127], 0)
	verdict(append(input, 0), 0)
	for i := range input {
		input[i] ^= 1
		verdict(input, 0)
		input[i] ^= 1
	}
	if !parent.delegatesFrameDeposit(f.Data) || parent.delegatesFrameDeposit(f.Data[1:]) {
		t.Fatal("wrong delegation binding")
	}
	other := slices.Clone(f.Data)
	other[len(other)-1] ^= 1
	if parent.delegatesFrameDeposit(other) {
		t.Fatal("delegatecall changed deposit")
	}
	parent.frameVaultEntry = false
	verdict(input, 0)
	// The public API lacks an executing parent, even for a caller argument
	// equal to the proxy. It cannot acquire the scoped STATICCALL binding.
	out, _, err := evm.StaticCall(f.Proxy, frameDepositAddress, input, NewGasBudget(50000, 0))
	if err != nil || !bytes.Equal(out, make([]byte, 32)) {
		t.Fatal("unbound lookup", out, err)
	}
	if _, _, err := evm.StaticCall(f.Proxy, frameDepositAddress, input, NewGasBudget(bound.RequiredGas(input)-1, 0)); !errors.Is(err, ErrOutOfGas) {
		t.Fatal("gas limit", err)
	}
}

func TestNEVMFrameDepositForwarding(t *testing.T) {
	evm, _, db, f := frameVaultVM(t, nil, false)
	// Sender code forwards the same value and all bytes. Even with the same
	// sender at the proxy, the entry call was to the forwarder.
	code := append(common.FromHex("365f5f375f5f365f3473"), f.Proxy[:]...)
	code = append(code, common.FromHex("5af15f5260205ff3")...)
	db.SetCode(f.Sender, code, tracing.CodeChangeGenesis)
	out, _, err := evm.Call(f.Sender, f.Sender, f.Data, NewGasBudget(500000, 0), f.amount())
	if err != nil || !bytes.Equal(out, make([]byte, 32)) || len(db.CurrentTxLogs()) != 0 || !db.GetBalance(f.Proxy).IsZero() {
		t.Fatal("forwarder", out, err)
	}
}
