// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package params

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestPrivateGKRActivationAndCompatibility(t *testing.T) {
	cfg := *AllEthashProtocolChanges
	cfg.ChainID = big.NewInt(31337)
	cfg.SyscoinBlock = new(big.Int)
	cfg.NexusBlock = new(big.Int)
	fork := PrivateGKRConfig{Block: 23, Relay: common.HexToAddress("0xbeef"), RelayCodeHash: common.HexToHash("0x44")}
	if cfg.IsPrivateGKR(big.NewInt(24)) {
		t.Fatal("private chain activated by default")
	}
	cfg.PrivateGKR = &fork
	if err := cfg.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	if cfg.IsPrivateGKR(big.NewInt(22)) || !cfg.IsPrivateGKR(big.NewInt(23)) {
		t.Fatal("wrong activation height")
	}
	for _, id := range []int64{1, 57, 5700, 5757} {
		pub := cfg
		pub.ChainID = big.NewInt(id)
		if pub.IsPrivateGKR(big.NewInt(24)) || pub.CheckConfigForkOrder() == nil {
			t.Fatalf("public activation for %d", id)
		}
	}
	changed := cfg
	other := fork
	other.RelayCodeHash[0] ^= 1
	changed.PrivateGKR = &other
	if err := cfg.CheckCompatible(&changed, 22, 0); err != nil {
		t.Fatal(err)
	}
	if err := cfg.CheckCompatible(&changed, 23, 0); err == nil || err.RewindToBlock != 22 {
		t.Fatalf("conflicting activated relay: %v", err)
	}
}
