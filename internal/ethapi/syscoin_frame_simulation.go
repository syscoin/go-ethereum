// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: signed NEVM Frame preflight.

package ethapi

import (
	"context"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/rpc"
)

// SimulateFrameTransaction executes a signed type-6 envelope at a canonical
// block's post-state, with that block's context. Receipt block fields identify
// the simulation anchor only. A paid revert has status 0. Invalid authorization
// is an RPC error. This neither submits the transaction nor predicts admission.
func (api *BlockChainAPI) SimulateFrameTransaction(ctx context.Context, raw hexutil.Bytes, block rpc.BlockNumberOrHash) (result map[string]any, err error) {
	if len(raw) == 0 || raw[0] != types.FrameTxType {
		return nil, errors.New("expected a raw NEVM Frame transaction")
	}
	var tx types.Transaction
	if err := tx.UnmarshalBinary(raw); err != nil {
		return nil, err
	}
	if cap := api.b.RPCGasCap(); cap != 0 && tx.Gas() > cap {
		// Clamping the signed gas budget would change the authorization.
		return nil, fmt.Errorf("Frame gas %d exceeds RPC gas cap %d", tx.Gas(), cap)
	}
	if err := checkFrameFee(&tx, api.b.RPCTxFeeCap()); err != nil {
		return nil, err
	}
	if n, ok := block.Number(); ok && n == rpc.PendingBlockNumber {
		return nil, errors.New("Frame simulation requires a canonical block")
	}
	block.RequireCanonical = true
	if timeout := api.b.RPCEVMTimeout(); timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	checkMetadata := BeginSyscoinMetadataRead(api.b)
	defer func() {
		if changed := checkMetadata(); changed != nil {
			result, err = nil, changed
		}
	}()
	base, header, err := api.b.StateAndHeaderByNumberOrHash(ctx, block)
	if err != nil {
		return nil, err
	}
	if base == nil || header == nil || header.Number == nil || !header.Number.IsInt64() || header.Number.Sign() < 0 {
		return nil, errors.New("missing Frame simulation state or header")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !api.b.ChainConfig().IsNEVMFrames(header.Number) || header.BaseFee == nil {
		return nil, core.ErrTxTypeNotSupported
	}
	// eth_call's unsigned message would drop the Frame authorization and
	// payment prefix. Use the block execution path on a private journal.
	db := base.Copy()
	db.SetTxContext(tx.Hash(), 0, 1)
	chain := NewChainContext(ctx, api.b)
	blockCtx := core.NewEVMBlockContext(header, chain, nil)
	evm := api.b.GetEVM(ctx, db, header, &vm.Config{}, &blockCtx)
	defer evm.Release()
	stop := context.AfterFunc(ctx, evm.Cancel)
	defer stop()
	receipt, _, err := core.ApplyTransaction(ctx, evm, core.NewGasPool(header.GasLimit), db, header, &tx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if chain.Error() != nil {
		return nil, chain.Error()
	}
	if db.Error() != nil {
		return nil, db.Error()
	}
	if err != nil {
		return nil, err
	}
	// The selected height may have changed branches while the EVM ran.
	canonical, err := api.b.HeaderByNumber(ctx, rpc.BlockNumber(header.Number.Int64()))
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if canonical == nil || canonical.Hash() != header.Hash() {
		return nil, errors.New("Frame simulation anchor is no longer canonical")
	}
	signer := types.MakeSigner(api.b.ChainConfig(), header.Number, header.Time)
	result = MarshalReceipt(receipt, header.Hash(), header.Number.Uint64(), signer, &tx, 0)
	result["simulated"] = true
	return result, nil
}
