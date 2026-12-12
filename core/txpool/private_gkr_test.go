// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package txpool

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

func TestPrivateGKRIntrinsicGas(t *testing.T) {
	cfg := *params.AllEthashProtocolChanges
	cfg.ChainID, cfg.SyscoinBlock, cfg.NexusBlock = big.NewInt(31337), common.Big0, common.Big0
	relay := common.Address{0x42}
	cfg.PrivateGKR = &params.PrivateGKRConfig{Block: 23, Relay: relay, RelayCodeHash: common.Hash{1}}
	opts := &ValidationOptions{Config: &cfg, Accept: 1, MaxSize: 1024, MinTip: new(big.Int)}
	data := crypto.Keccak256([]byte("submitBlake2s(uint64,bytes32,bytes32,bytes)"))[:4]
	gas, err := core.IntrinsicGas(data, nil, nil, false, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer := types.LatestSigner(&cfg)
	check := func(height int64, to common.Address, limit uint64, want error) {
		t.Helper()
		head := &types.Header{Number: big.NewInt(height), Difficulty: common.Big1, GasLimit: 30_000_000}
		tx := types.MustSignNewTx(key, signer, &types.LegacyTx{To: &to, Data: data, Gas: limit, GasPrice: common.Big1})
		if err := ValidateTransaction(tx, head, signer, opts); !errors.Is(err, want) {
			t.Fatalf("block %d recipient %v gas %d: got %v, want %v", height, to, limit, err, want)
		}
	}
	check(22, relay, gas, nil)
	check(23, common.Address{0x43}, gas, nil)
	check(23, relay, gas+1_999_999, core.ErrIntrinsicGas)
	check(23, relay, gas+2_000_000, nil)
}
