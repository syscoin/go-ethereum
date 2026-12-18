// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: NEVM Frame profile discovery.

package ethapi

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

const (
	nevmFrameProfile = "eip8141"
	nevmFrameFeeKind = "nativeSys"
)

// GetFrameStatus reports the profile at the current executed head. Wallets
// bind the returned genesis to their configured network independently. A
// pending child at the fork boundary must not advertise early activation.
func (api *BlockChainAPI) GetFrameStatus(ctx context.Context) (map[string]interface{}, error) {
	cfg := api.b.ChainConfig()
	if cfg == nil || cfg.ChainID == nil || !cfg.ChainID.IsUint64() || (cfg.ChainID.Uint64() != 57 && cfg.ChainID.Uint64() != 5700) {
		return nil, errors.New("Frame status requires a NEVM network")
	}
	head := api.b.CurrentBlock()
	if head == nil || head.Number == nil || !head.Number.IsUint64() {
		return nil, errors.New("missing executed NEVM head")
	}
	headHash := head.Hash()
	genesisHash := headHash
	if head.Number.Sign() != 0 {
		// Use block zero explicitly. The earliest tag can refer to a history
		// pruning cutoff, which is not the genesis block.
		genesis, err := api.b.HeaderByNumber(ctx, 0)
		if err != nil {
			return nil, err
		}
		if genesis == nil || genesis.Number == nil || genesis.Number.Sign() != 0 {
			return nil, errors.New("missing NEVM genesis")
		}
		genesisHash = genesis.Hash()
	}
	return map[string]interface{}{
		"chainId":       (*hexutil.Big)(cfg.ChainID),
		"genesisHash":   genesisHash,
		"blockNumber":   hexutil.Uint64(head.Number.Uint64()),
		"blockHash":     headHash,
		"active":        cfg.IsNEVMFrames(head.Number),
		"type":          hexutil.Uint(types.FrameTxType),
		"frameProfile":  nevmFrameProfile,
		"frameFeeAsset": map[string]string{"kind": nevmFrameFeeKind},
	}, nil
}

// Cost includes external transfers. Avoid copying the entire envelope to
// isolate its signed fee ceiling when checking the node's local RPC policy.
func frameMaxFee(tx *types.Transaction) *big.Int {
	return new(big.Int).Sub(tx.Cost(), tx.Value())
}

func checkFrameFee(tx *types.Transaction, cap float64) error {
	if cap == 0 {
		return nil
	}
	// Preserve each wei of the signed limit when comparing with the RPC
	// setting in decimal SYS, including at the exact configured boundary.
	limit, ok := new(big.Rat).SetString(strconv.FormatFloat(cap, 'g', -1, 64))
	if !ok || limit.Sign() < 0 {
		return errors.New("invalid Frame RPC tx fee cap")
	}
	limit.Mul(limit, big.NewRat(params.Ether, 1))
	if fee := frameMaxFee(tx); new(big.Rat).SetInt(fee).Cmp(limit) > 0 {
		return fmt.Errorf("Frame tx fee (%v wei) exceeds the configured cap (%v SYS)", fee, cap)
	}
	return nil
}
