// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package core

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/podaproof"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

type referenceFixture struct {
	Statement, Recursion, VK common.Hash
	Contracts                map[string]struct {
		Address  common.Address
		CodeHash common.Hash
		Code     hexutil.Bytes
	}
	Publication     podaproof.Publication
	NEVMHeader      *types.Header
	Blob, RelayInit hexutil.Bytes
}

func readReferenceFixture(t *testing.T) *referenceFixture {
	t.Helper()
	f, e := os.Open("testdata/private-gkr-ref.json.gz")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	gz, e := gzip.NewReader(f)
	if e != nil {
		t.Fatal(e)
	}
	defer gz.Close()
	var fixture referenceFixture
	if e = json.NewDecoder(gz).Decode(&fixture); e != nil {
		t.Fatal(e)
	}
	return &fixture
}

type referenceHistory struct {
	ChainContext
	cfg     *params.ChainConfig
	parent  *types.Header
	paired  []byte
	archive podaproof.Archive
	reads   int
}

func (h *referenceHistory) Config() *params.ChainConfig { return h.cfg }

func (h *referenceHistory) Engine() consensus.Engine { return ethash.NewFaker() }

func (h *referenceHistory) GetHeader(hsh common.Hash, n uint64) *types.Header {
	if h.parent != nil && h.parent.Number.Uint64() == n && h.parent.Hash() == hsh {
		return h.parent
	}
	return nil
}

func (h *referenceHistory) ReadSYSHash(n uint64) []byte { return h.paired }

func (h *referenceHistory) ReadPrivateProof(key [33]byte) ([]byte, error) {
	h.reads++
	return h.archive.Read(key)
}

func (f *referenceFixture) deployRelay(t *testing.T, cfg *params.ChainConfig) (*state.StateDB, common.Address, common.Hash) {
	t.Helper()
	st, e := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if e != nil {
		t.Fatal(e)
	}
	expected := map[string]common.Hash{
		"setup":   common.HexToHash("0x472fae200436f46ef61c0639942254a120424d59ac293dd323824aa9ac722fed"),
		"wrap":    common.HexToHash("0x110d73d26a4ae29ef3576210e300e3b7a549ac26e63ef8124a792aa61eef5ebd"),
		"adapter": common.HexToHash("0x445ff34289b8288a3c3b2bbaa5bdbbb3535741044d12a772b88154e89afdc1c3"),
	}
	for name, want := range expected {
		c := f.Contracts[name]
		if c.CodeHash != want || crypto.Keccak256Hash(c.Code) != want {
			t.Fatal("changed fixture runtime at", c.Address)
		}
		st.SetCode(c.Address, c.Code)
	}
	header := &types.Header{Number: big.NewInt(1110), Difficulty: new(big.Int), GasLimit: 30_000_000, BaseFee: new(big.Int)}
	evm := vm.NewEVM(NewEVMBlockContext(header, &referenceHistory{cfg: cfg}, &common.Address{}), st, cfg, vm.Config{})
	origin := common.HexToAddress("0x4870")
	st.Prepare(cfg.Rules(header.Number, true, header.Time), origin, common.Address{}, nil, vm.ActivePrecompiles(cfg.Rules(header.Number, true, header.Time)), nil)
	init := bytes.Clone(f.RelayInit)
	init = append(init, common.LeftPadBytes(f.Contracts["adapter"].Address.Bytes(), 32)...)
	init = append(init, f.VK[:]...)
	code, addr, _, err := evm.Create(origin, init, 5_000_000, new(uint256.Int))
	if err != nil || len(code) == 0 {
		t.Fatalf("relay CREATE: %v", err)
	}
	st.Finalise(true)
	return st, addr, crypto.Keccak256Hash(code)
}

func TestPrivateGKRRegisteredProof(t *testing.T) {
	f := readReferenceFixture(t)
	if f.Statement != common.HexToHash("0x50cb189c59460505649cd48e1e4ef934a03bbbadd5d0c96794518133cded597f") || f.NEVMHeader.Hash() != common.HexToHash("0xced6cffd02a5d81877f67fd22ee813fed205126688252c627528b831f36fcccd") {
		t.Fatal("registered batch/header fixture drift")
	}
	key := podaproof.VersionHash(f.Blob)
	if hexutil.Encode(key[:]) != "0x01ffcd417f85bcd00fb6c73a9561800be61c031d0f290c654c99f1993ba675e46f" {
		t.Fatal("registered proof content changed")
	}
	p, err := f.Publication.Verify(key[:])
	if err != nil {
		t.Fatal(err)
	}
	cfg := *params.AllDevChainProtocolChanges
	cfg.ChainID = big.NewInt(31337)
	cfg.SyscoinBlock = big.NewInt(0)
	cfg.NexusBlock = big.NewInt(0)
	cfg.ShanghaiBlock = big.NewInt(0)
	base, relay, codeHash := f.deployRelay(t, &cfg)
	legacy := cfg
	cfg.PrivateGKR = &params.PrivateGKRConfig{Block: 1104, Relay: relay, RelayCodeHash: codeHash}
	h := &types.Header{ParentHash: f.NEVMHeader.Hash(), Number: new(big.Int).Add(f.NEVMHeader.Number, big.NewInt(1)), Difficulty: new(big.Int), BaseFee: new(big.Int), GasLimit: 30_000_000, Time: f.NEVMHeader.Time + 1}
	data, err := f.Publication.Calldata(f.NEVMHeader.Number.Uint64(), key, f.Statement)
	if err != nil {
		t.Fatal(err)
	}
	archive := podaproof.Archive(t.TempDir())
	if err = archive.Store(f.Blob, key); err != nil {
		t.Fatal(err)
	}
	original := &referenceHistory{cfg: &cfg, parent: f.NEVMHeader, paired: p.CoreHash[:], archive: archive}
	disabled := *original
	disabled.cfg = &legacy
	wrongStatement := bytes.Clone(data)
	wrongStatement[99] ^= 1
	wrongPair := *original
	wrongPair.paired = bytes.Repeat([]byte{0x45}, 32)
	missing := *original
	missing.archive = podaproof.Archive(t.TempDir())
	brokenAnchor := *original
	brokenAnchor.paired = nil
	malformed := bytes.Clone(data)
	malformed[36] ^= 1
	slot := crypto.Keccak256Hash(f.Statement[:], make([]byte, 32))
	for _, tc := range []struct {
		name                 string
		chain                *referenceHistory
		data                 []byte
		unavailable, success bool
		reads                int
	}{
		{"disabled fork exposes no private precompile", &disabled, data, false, false, 0},
		{"pinned wrap records registered statement", original, data, false, true, 1},
		{"one bit different batch rolls back wrap receipt", original, wrongStatement, false, false, 1},
		{"reorg removes publication authority", &wrongPair, data, false, false, 0},
		{"invalid typed inclusion rejected before disk", original, malformed, false, false, 0},
		{"authenticated input absent", &missing, data, true, false, 1},
		{"historical pair absent", &brokenAnchor, data, true, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := base.Copy()
			history := *tc.chain
			history.reads = 0
			evm := vm.NewEVM(NewEVMBlockContext(h, &history, &common.Address{}), st, history.cfg, vm.Config{NoBaseFee: true})
			msg := &Message{From: common.HexToAddress("0xc011"), To: &relay, GasLimit: 15_000_000, GasPrice: new(big.Int), GasFeeCap: new(big.Int), GasTipCap: new(big.Int), Value: new(big.Int), Data: tc.data}
			res, err := ApplyMessage(evm, msg, new(GasPool).AddGas(30_000_000))
			if errors.Is(err, podaproof.ErrUnavailable) != tc.unavailable || !tc.unavailable && err != nil {
				t.Fatalf("execution unavailable=%t: %v", tc.unavailable, err)
			}
			if tc.unavailable && res != nil {
				t.Fatalf("unexpected receipt/result on missing input: %v", res)
			}
			if res != nil && (res.Failed() == tc.success) {
				t.Fatalf("result success=%t, err=%v data=%x", tc.success, res.Err, res.ReturnData)
			}
			if history.reads != tc.reads {
				t.Fatalf("read archive %d times, want %d", history.reads, tc.reads)
			}
			stored := st.GetState(f.Contracts["adapter"].Address, slot)
			if (stored == common.HexToHash("0x1")) != tc.success {
				t.Fatal("wrong receipt", stored)
			}
			if tc.success {
				t.Logf("reference %d bytes, wire %d, gas %d, relay %s runtime %s, statement %s", len(data), len(f.Blob)-8, res.UsedGas, relay, codeHash, f.Statement)
			}
		})
	}
}

func TestPrivateGKRInlineRemainsAvailable(t *testing.T) {
	f := readReferenceFixture(t)
	cfg := *params.AllDevChainProtocolChanges
	cfg.ChainID = big.NewInt(31337)
	cfg.SyscoinBlock = common.Big0
	cfg.NexusBlock = common.Big0
	cfg.ShanghaiBlock = common.Big0
	st, relay, hash := f.deployRelay(t, &cfg)
	cfg.PrivateGKR = &params.PrivateGKRConfig{Block: 1104, Relay: relay, RelayCodeHash: hash}
	h := &types.Header{Number: big.NewInt(1110), Difficulty: new(big.Int), GasLimit: 30_000_000, BaseFee: new(big.Int)}
	hist := &referenceHistory{cfg: &cfg}
	evm := vm.NewEVM(NewEVMBlockContext(h, hist, &common.Address{}), st, &cfg, vm.Config{NoBaseFee: true})
	key := podaproof.VersionHash(f.Blob)
	wire, err := podaproof.Open(f.Blob, key[:])
	if err != nil {
		t.Fatal(err)
	}
	target := f.Contracts["wrap"].Address
	msg := &Message{To: &target, GasLimit: 15_000_000, GasPrice: new(big.Int), GasFeeCap: new(big.Int), GasTipCap: new(big.Int), Value: new(big.Int), Data: wire}
	result, err := ApplyMessage(evm, msg, new(GasPool).AddGas(30_000_000))
	if err != nil || result.Failed() || !bytes.Equal(result.ReturnData, append(f.Statement.Bytes(), f.Recursion.Bytes()...)) || hist.reads != 0 {
		t.Fatalf("ordinary inline verification: %v %v", err, result)
	}
}
