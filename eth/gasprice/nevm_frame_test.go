// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package gasprice

import (
	"context"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
)

// SYSCOIN: a one-wei guaranteed tip can be much higher after a partial gas
// refund. The historical oracle should report what the block actually paid.
type frameOracleBackend struct {
	OracleBackend
	block    *types.Block
	receipts types.Receipts
	reads    int
}

func (b *frameOracleBackend) ChainConfig() *params.ChainConfig {
	cfg := *params.SyscoinChainConfig
	cfg.NEVMFramesBlock = big.NewInt(1000000)
	return &cfg
}
func (b *frameOracleBackend) BlockByNumber(context.Context, rpc.BlockNumber) (*types.Block, error) {
	return b.block, nil
}
func (b *frameOracleBackend) GetReceipts(context.Context, common.Hash) (types.Receipts, error) {
	b.reads++
	return b.receipts, nil
}

func TestNEVMFramePriceSampling(t *testing.T) {
	f := &types.FrameTx{ChainID: big.NewInt(57), Sender: common.Address{0: 1}, Tip: big.NewInt(5000),
		Frames: []types.Frame{{Mode: types.FrameModeVerify, Flags: 3, ExecutionGas: 50000}}}
	gas := types.NewTx(f).Gas()
	f.MaxFee = new(big.Int).SetUint64(gas*1001 + 1)
	tx := types.NewTx(f)
	h := &types.Header{Number: big.NewInt(1000000), GasLimit: 30000000, GasUsed: gas/3 + gas, BaseFee: big.NewInt(1000)}
	if tx.EffectiveGasTipValue(h.BaseFee).Int64() != 1 {
		t.Fatal("test requires a one-wei guaranteed tip")
	}
	f.Sender[0] = 2
	b := &frameOracleBackend{
		block:    types.NewBlockWithHeader(h).WithBody(types.Body{Transactions: []*types.Transaction{tx, types.NewTx(f)}}),
		receipts: types.Receipts{{Type: types.FrameTxType, GasUsed: gas / 3, FrameFeePaid: new(big.Int).Set(f.MaxFee)}, {Type: types.FrameTxType, GasUsed: gas}},
	}
	oracle := &Oracle{backend: b}
	sample := func() results {
		ch := make(chan results, 1)
		oracle.getBlockValues(context.Background(), 1000000, 2, nil, ch, nil)
		return <-ch
	}
	want := f.MaxFee.Uint64()/(gas/3) - 1000
	r := sample()
	if b.reads != 1 || r.err != nil || len(r.values) != 2 || r.values[0].Uint64() != 1 || r.values[1].Uint64() != want {
		t.Fatal("incorrect sampled tips", r.values, r.err, b.reads)
	}
	bf := &blockFees{blockNumber: 1000000, header: h, block: b.block, receipts: b.receipts}
	oracle.processBlock(bf, []float64{0, 50, 100})
	if bf.err != nil || len(bf.results.reward) != 3 || bf.results.reward[0].Uint64() != 1 || bf.results.reward[1].Uint64() != 1 || bf.results.reward[2].Uint64() != want {
		t.Fatal("incorrect realized fee history", bf.results.reward, bf.err)
	}
	if b.receipts[0].FrameFeePaid.Cmp(f.MaxFee) != 0 {
		t.Fatal("oracle mutated fee")
	}
	// An EOA tip between the floor and the realized tip must sort first.
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ordinary := types.MustSignNewTx(key, types.MakeSigner(b.ChainConfig(), h.Number, h.Time), &types.LegacyTx{
		GasPrice: big.NewInt(1010), Gas: params.TxGas, To: &f.Sender,
	})
	b.block = types.NewBlockWithHeader(h).WithBody(types.Body{Transactions: []*types.Transaction{tx, ordinary}})
	b.receipts[1] = &types.Receipt{Type: types.LegacyTxType, GasUsed: params.TxGas}
	if r := sample(); r.err != nil || len(r.values) != 2 || r.values[0].Uint64() != 10 || r.values[1].Uint64() != want || b.reads != 2 {
		t.Fatal("incorrect mixed transaction sampling", r.values, r.err, b.reads)
	}
	bf = &blockFees{blockNumber: 1000000, header: h, block: b.block, receipts: b.receipts[:1]}
	oracle.processBlock(bf, []float64{50})
	if bf.err == nil {
		t.Fatal("accepted a truncated receipt list")
	}
	b.receipts = nil
	if r := sample(); r.err == nil {
		t.Fatal("missing Frame receipts accepted")
	}
	b.block = types.NewBlockWithHeader(h).WithBody(types.Body{Transactions: []*types.Transaction{ordinary}})
	if r := sample(); r.err != nil || len(r.values) != 1 || r.values[0].Uint64() != 10 || b.reads != 3 {
		t.Fatal("ordinary block fetched receipts")
	}
}
