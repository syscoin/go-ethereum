// Copyright 2026 The Syscoin Developers
// This file is part of the go-ethereum library.
// SPDX-License-Identifier: LGPL-3.0-or-later

package types

import (
	"bytes"
	"errors"
	"io"
	"math"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

// SYSCOIN: EIP-8141 d44d2fd4, with nonce keys and blobs disabled.
const FrameTxType = 0x06

const (
	FrameModeDefault uint8 = iota
	FrameModeVerify
	FrameModeSender
	FrameModeProof
)

const (
	FrameApprovePayment uint8 = 1 << iota
	FrameApproveExecution
	FrameAtomicBatch
	// FrameRequireTrue opts an external SENDER call into strict ABI bool
	// return checking. It may also participate in an atomic group.
	FrameRequireTrue

	frameKnownFlags = FrameApprovePayment | FrameApproveExecution | FrameAtomicBatch | FrameRequireTrue
)

const (
	// MaxFrameCount is shared by the transaction, receipt and peer decoders.
	MaxFrameCount            = 64
	maxFrameCount            = MaxFrameCount
	frameClaimSize           = 64
	frameExecutionCap        = 1 << 24
	frameBaseGas      uint64 = 12000
	frameDataFloorGas uint64 = 64
	frameOverheadGas  uint64 = 475
	// FrameMinGas is a lower bound on paid gas, including after refunds.
	// The floor covers the empty nonce key, a nonce byte and at least one frame.
	FrameMinGas uint64 = frameBaseGas + 2*frameDataFloorGas + frameOverheadGas
)

var (
	errFrameGas         = errors.New("invalid frame gas limits")
	errFrameWire        = errors.New("invalid frame transaction")
	frameExpiryVerifier = common.HexToAddress("0x81413f0cf12e9b6a49b1d0439e081c577d57ffff")
)

// FrameTx carries the claimed sender. Authorization is checked by the Frame
// execution path. MaxFee is an aggregate limit, while Tip is per unit of gas.
type FrameTx struct {
	ChainID *big.Int
	Nonce   uint64
	Sender  common.Address
	Frames  []Frame
	MaxFee  *big.Int
	Tip     *big.Int
	// Used only by the immutable Transaction after copying or decoding.
	gasLimit uint64
}

// Frame is a single independently metered call. A nil target denotes the sender.
type Frame struct {
	Mode         uint8
	Flags        uint8
	Target       *common.Address
	ExecutionGas uint64
	StateGas     uint64
	Value        *big.Int
	Data         []byte
}

// FrameTx returns a detached copy. Mutating it cannot change a cached sender or hash.
func (tx *Transaction) FrameTx() *FrameTx {
	if data, ok := tx.inner.(*FrameTx); ok {
		return data.clone()
	}
	return nil
}

// FrameSigningHash is the digest bound by PROOF claims. Non-Frame transactions return zero.
func (tx *Transaction) FrameSigningHash() common.Hash {
	if data, ok := tx.inner.(*FrameTx); ok {
		return data.sigHash(nil)
	}
	return common.Hash{}
}

func frameInt(n *big.Int) *big.Int {
	if n == nil {
		return new(big.Int)
	}
	return new(big.Int).Set(n)
}

func (tx *FrameTx) clone() *FrameTx {
	c := &FrameTx{ChainID: frameInt(tx.ChainID), Nonce: tx.Nonce, Sender: tx.Sender,
		Frames: make([]Frame, len(tx.Frames)), MaxFee: frameInt(tx.MaxFee), Tip: frameInt(tx.Tip)}
	for i, f := range tx.Frames {
		c.Frames[i] = f
		c.Frames[i].Target = copyAddressPtr(f.Target)
		c.Frames[i].Data = common.CopyBytes(f.Data)
		c.Frames[i].Value = frameInt(f.Value)
	}
	return c
}

func (tx *FrameTx) copy() TxData {
	c := tx.clone()
	_, _, c.gasLimit, _ = c.GasLimits()
	return c
}

func (*FrameTx) txType() byte           { return FrameTxType }
func (tx *FrameTx) chainID() *big.Int   { return frameInt(tx.ChainID) }
func (*FrameTx) accessList() AccessList { return nil }
func (*FrameTx) data() []byte           { return nil }
func (tx *FrameTx) gas() uint64         { return tx.gasLimit }
func (tx *FrameTx) gasFeeCap() *big.Int {
	if tx.gasLimit == 0 {
		return new(big.Int)
	}
	return new(big.Int).Quo(tx.MaxFee, new(big.Int).SetUint64(tx.gasLimit))
}
func (tx *FrameTx) gasPrice() *big.Int  { return tx.gasFeeCap() }
func (tx *FrameTx) gasTipCap() *big.Int { return tx.Tip }
func (tx *FrameTx) nonce() uint64       { return tx.Nonce }
func (*FrameTx) to() *common.Address    { return nil }

// This is the zkSYS RPC and pool projection. The VM applies the actual values
// separately in frame order, and a combined amount has no single recipient.
func (tx *FrameTx) value() *big.Int {
	total := new(big.Int)
	for _, f := range tx.Frames {
		if f.Mode == FrameModeSender && f.Target != nil && *f.Target != tx.Sender {
			total.Add(total, f.Value)
		}
	}
	return total
}

func (tx *FrameTx) effectiveGasPrice(dst, baseFee *big.Int) *big.Int {
	cap := tx.gasFeeCap()
	if baseFee == nil || dst.Add(baseFee, tx.Tip).Cmp(cap) > 0 {
		return dst.Set(cap)
	}
	return dst
}

func (*FrameTx) rawSignatureValues() (*big.Int, *big.Int, *big.Int) {
	return new(big.Int), new(big.Int), new(big.Int)
}
func (*FrameTx) setSignatureValues(*big.Int, *big.Int, *big.Int, *big.Int) {
	panic("Frame transactions do not use ECDSA")
}

// The envelope and signing preimage differ only at each proof's data item.
// A length is signed even for an empty witness. Hashing all proof bytes in
// one pass instead of concatenating their digests would change the ID.
func (tx *FrameTx) fields(signing bool) []any {
	entries := make([]any, len(tx.Frames))
	for i, f := range tx.Frames {
		var data any = f.Data
		if signing && f.Mode == FrameModeProof {
			data = []any{f.Data[:frameClaimSize], uint64(len(f.Data) - frameClaimSize)}
		}
		var target []byte
		if f.Target != nil {
			target = f.Target[:]
		}
		entries[i] = []any{f.Mode, f.Flags, target, [2]uint64{f.ExecutionGas, f.StateGas}, f.Value, data}
	}
	return []any{tx.ChainID, struct{}{}, tx.Nonce, tx.Sender, entries, [2]*big.Int{tx.MaxFee, tx.Tip}, struct{}{}}
}

func (tx *FrameTx) sigHash(_ *big.Int) common.Hash {
	if tx.Validate() != nil {
		return common.Hash{}
	}
	return prefixedRlpHash(FrameTxType, tx.fields(true))
}

func (tx *FrameTx) transactionID() common.Hash {
	if tx.Validate() != nil {
		return common.Hash{}
	}
	var digests []byte
	for _, f := range tx.Frames {
		if f.Mode == FrameModeProof {
			digests = append(digests, crypto.Keccak256(f.Data[frameClaimSize:])...)
		}
	}
	signature := prefixedRlpHash(FrameTxType, tx.fields(true))
	return prefixedRlpHash(FrameTxType, []any{signature, crypto.Keccak256Hash(digests)})
}

func (tx *FrameTx) encode(b *bytes.Buffer) error { return tx.EncodeRLP(b) }
func (tx *FrameTx) decode(input []byte) error    { return rlp.DecodeBytes(input, tx) }

// EncodeRLP writes the inner payload. Transaction supplies the type byte.
func (tx FrameTx) EncodeRLP(w io.Writer) error {
	if err := tx.Validate(); err != nil {
		return err
	}
	return rlp.Encode(w, tx.fields(false))
}

// DecodeRLP rejects reserved fields as well as older private type-6 layouts.
func (tx *FrameTx) DecodeRLP(s *rlp.Stream) error {
	var wire struct {
		ChainID   *big.Int
		NonceKeys struct{}
		Nonce     uint64
		Sender    common.Address
		Frames    frameList
		Fees      [2]*big.Int
		Blobs     struct{}
	}
	if err := s.Decode(&wire); err != nil {
		return err
	}
	inner := FrameTx{ChainID: wire.ChainID, Nonce: wire.Nonce, Sender: wire.Sender, Frames: wire.Frames, MaxFee: wire.Fees[0], Tip: wire.Fees[1]}
	_, _, gas, err := inner.GasLimits()
	if err != nil {
		return err
	}
	inner.gasLimit = gas
	*tx = inner
	return nil
}

type frameList []Frame

// Bound list growth before decoding any more frames than the profile allows.
func (list *frameList) DecodeRLP(s *rlp.Stream) error {
	if _, err := s.List(); err != nil {
		return err
	}
	for s.MoreDataInList() {
		if len(*list) == maxFrameCount {
			return errFrameWire
		}
		var f struct {
			Mode   uint8
			Flags  uint8
			Target *common.Address `rlp:"nil"`
			Limits [2]uint64
			Value  *big.Int
			Data   []byte
		}
		if err := s.Decode(&f); err != nil {
			return err
		}
		*list = append(*list, Frame{Mode: f.Mode, Flags: f.Flags, Target: f.Target,
			ExecutionGas: f.Limits[0], StateGas: f.Limits[1], Value: f.Value, Data: f.Data})
	}
	return s.ListEnd()
}

// Validate checks static rules only. Neither admission nor authorization follows.
func (tx *FrameTx) Validate() error {
	_, _, _, err := tx.GasLimits()
	return err
}

func frameUint256(n *big.Int) bool {
	return n != nil && n.Sign() >= 0 && n.BitLen() <= 256
}

func frameDataGas(data []byte) uint64 {
	// Each zero byte costs four units and each nonzero byte costs sixteen.
	return 16*uint64(len(data)) - 12*uint64(bytes.Count(data, []byte{0}))
}

// GasLimits returns intrinsic gas, calldata floor and the full maximum gas.
// The execution cap includes the floor but excludes the independent state
// budget. The final sum must also fit a Geth gas counter.
func (tx *FrameTx) GasLimits() (intrinsic, floor, maxGas uint64, err error) {
	if tx == nil || !frameUint256(tx.ChainID) || !frameUint256(tx.MaxFee) || !frameUint256(tx.Tip) ||
		tx.Nonce == math.MaxUint64 || len(tx.Frames) == 0 || len(tx.Frames) > maxFrameCount {
		return 0, 0, 0, errFrameWire
	}
	nonce := rlp.AppendUint64([]byte{0xc0}, tx.Nonce)
	intrinsic = frameBaseGas + frameDataGas(nonce)
	floor = frameBaseGas + frameDataFloorGas*uint64(len(nonce))
	var execution, state uint64
	var value big.Int
	var atomic, nonProof, expiry bool
	for i, f := range tx.Frames {
		if f.Mode > FrameModeProof || f.Flags&^frameKnownFlags != 0 || !frameUint256(f.Value) ||
			(f.Mode != FrameModeSender && f.Value.Sign() != 0) {
			return 0, 0, 0, errFrameWire
		}
		external := f.Target != nil && *f.Target != tx.Sender
		if f.Flags&FrameRequireTrue != 0 && (!external || f.Mode != FrameModeSender || f.Flags&(FrameApprovePayment|FrameApproveExecution) != 0) {
			return 0, 0, 0, errFrameWire
		}
		if external && f.Flags&FrameApproveExecution != 0 {
			return 0, 0, 0, errFrameWire
		}
		batch := f.Flags&FrameAtomicBatch != 0
		if (batch || atomic) && (f.Mode == FrameModeVerify || f.Flags&(FrameApprovePayment|FrameApproveExecution) != 0) ||
			batch && i == len(tx.Frames)-1 {
			return 0, 0, 0, errFrameWire
		}
		atomic = batch
		if f.Mode == FrameModeVerify && f.Target != nil && *f.Target == frameExpiryVerifier {
			if expiry || f.Flags != 0 || f.StateGas != 0 || len(f.Data) != 8 {
				return 0, 0, 0, errFrameWire
			}
			expiry = true
		}
		overhead := frameOverheadGas
		if external && f.Value.Sign() != 0 {
			overhead += 6000
			if value.Add(&value, f.Value).BitLen() > 256 {
				return 0, 0, 0, errFrameWire
			}
		}
		if uint64(len(f.Data)) > frameExecutionCap/frameDataFloorGas || f.ExecutionGas > frameExecutionCap-execution || f.StateGas > math.MaxUint64-state {
			return 0, 0, 0, errFrameGas
		}
		execution += f.ExecutionGas
		state += f.StateGas
		floor += overhead + frameDataFloorGas*uint64(len(f.Data))
		if floor > frameExecutionCap {
			return 0, 0, 0, errFrameGas
		}
		weighted := f.Data
		if f.Mode == FrameModeProof {
			if nonProof || f.Flags != 0 || f.StateGas != 0 || len(f.Data) < frameClaimSize || common.BytesToHash(f.Data[:32]) == (common.Hash{}) {
				return 0, 0, 0, errFrameWire
			}
			// Proof witnesses pay the nonzero rate even for zero bytes.
			weighted = f.Data[:frameClaimSize]
			intrinsic += 16 * uint64(len(f.Data)-frameClaimSize)
		} else {
			nonProof = true
		}
		intrinsic += overhead + frameDataGas(weighted)
	}
	billed := max(execution+intrinsic, floor)
	if billed > frameExecutionCap || billed > math.MaxUint64-state {
		return 0, 0, 0, errFrameGas
	}
	return intrinsic, floor, billed + state, nil
}

// FeeBudget follows zkOS frame_wire/constraints.rs. Reserve the exact
// aggregate amount. Rounding down the per-gas projection cannot reduce it.
func (tx *FrameTx) FeeBudget(baseFee *big.Int) (reserve, gasPrice *big.Int, err error) {
	gas, reserve, err := tx.reservation(baseFee)
	if err != nil {
		return nil, nil, err
	}
	return reserve, new(big.Int).Quo(reserve, new(big.Int).SetUint64(gas)), nil
}

func (tx *FrameTx) reservation(baseFee *big.Int) (gas uint64, reserve *big.Int, err error) {
	_, _, gas, err = tx.GasLimits()
	if err != nil {
		return 0, nil, err
	}
	if !frameUint256(baseFee) {
		return 0, nil, errFrameWire
	}
	units := new(big.Int).SetUint64(gas)
	required := new(big.Int).Mul(baseFee, units)
	if required.Cmp(tx.MaxFee) > 0 {
		return 0, nil, ErrGasFeeCapTooLow
	}
	reserve = new(big.Int).Mul(tx.Tip, units)
	reserve.Add(reserve, required)
	if reserve.Cmp(tx.MaxFee) > 0 {
		reserve.Set(tx.MaxFee)
	}
	return gas, reserve, nil
}

// ChargedFee applies the signed priority price to paid gas, bounded by the
// original reservation, as in zkOS block_flow/zk/receipt/frame.rs.
func (tx *FrameTx) ChargedFee(gasUsed uint64, baseFee *big.Int) (*big.Int, error) {
	gas, reserve, err := tx.reservation(baseFee)
	if err != nil {
		return nil, err
	}
	if gasUsed > gas {
		return nil, errFrameGas
	}
	paid := new(big.Int).Add(baseFee, tx.Tip)
	paid.Mul(paid, new(big.Int).SetUint64(gasUsed))
	if paid.Cmp(reserve) > 0 {
		return reserve, nil
	}
	return paid, nil
}
