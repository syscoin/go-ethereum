// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package params

import (
	"errors"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
)

// PrivateGKRConfig pins the consuming relay in the explicit 31337 rehearsal fork.
type PrivateGKRConfig struct {
	Block         uint64         `json:"block"`
	Relay         common.Address `json:"relay"`
	RelayCodeHash common.Hash    `json:"relayCodeHash"`
}

func (c *ChainConfig) checkPrivateGKR() error {
	p := c.PrivateGKR
	if p == nil {
		return nil
	}
	if p.Block == 0 || !c.IsPrivateGKR(new(big.Int).SetUint64(p.Block)) ||
		p.Relay == (common.Address{}) || p.RelayCodeHash == (common.Hash{}) {
		return errors.New("private GKR requires an explicit post-genesis Nexus fork, chain 31337 and a pinned relay")
	}
	return nil
}

func (c *ChainConfig) IsPrivateGKR(n *big.Int) bool {
	return c.PrivateGKR != nil && c.ChainID != nil && c.ChainID.IsUint64() && c.ChainID.Uint64() == 31337 &&
		n != nil && n.IsUint64() && n.Uint64() >= c.PrivateGKR.Block && c.IsNexus(n) && c.IsSyscoin(n)
}

func (c *ChainConfig) privateGKRCompatible(other *ChainConfig, head *big.Int) *ConfigCompatError {
	if c.PrivateGKR == nil && other.PrivateGKR == nil || c.PrivateGKR != nil && other.PrivateGKR != nil && *c.PrivateGKR == *other.PrivateGKR {
		return nil
	}
	if !c.IsPrivateGKR(head) && !other.IsPrivateGKR(head) {
		return nil
	}
	var old, newBlock *big.Int
	if c.PrivateGKR != nil {
		old = new(big.Int).SetUint64(c.PrivateGKR.Block)
	}
	if other.PrivateGKR != nil {
		newBlock = new(big.Int).SetUint64(other.PrivateGKR.Block)
	}
	return newBlockCompatError("private GKR settings", old, newBlock)
}
