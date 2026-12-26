// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: Type-6 receipt, frame journals and compact storage.

package types

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/rlp"
)

// A failed atomic group skips its remaining calls.
const FrameStatusSkipped = uint64(2)

// FrameGasUsed separates executed work from surviving state charges.
type FrameGasUsed struct {
	Execution uint64
	State     uint64
}

// FrameReceipt is a single outcome in the transaction's original frame order.
type FrameReceipt struct {
	Status  uint64
	GasUsed FrameGasUsed
	Logs    []*Log
}

type frameGasJSON struct {
	Execution *hexutil.Uint64 `json:"execution"`
	State     *hexutil.Uint64 `json:"state"`
}
type frameReceiptJSON struct {
	Status  *hexutil.Uint64 `json:"status"`
	GasUsed frameGasJSON    `json:"gasUsed"`
	Logs    []*Log          `json:"logs"`
}

func (f FrameReceipt) MarshalJSON() ([]byte, error) {
	if f.Logs == nil {
		f.Logs = []*Log{}
	}
	return json.Marshal(frameReceiptJSON{
		Status:  (*hexutil.Uint64)(&f.Status),
		GasUsed: frameGasJSON{(*hexutil.Uint64)(&f.GasUsed.Execution), (*hexutil.Uint64)(&f.GasUsed.State)},
		Logs:    f.Logs,
	})
}

func (f *FrameReceipt) UnmarshalJSON(input []byte) error {
	var dec frameReceiptJSON
	if err := json.Unmarshal(input, &dec); err != nil {
		return err
	}
	if dec.Status == nil || dec.GasUsed.Execution == nil || dec.GasUsed.State == nil || dec.Logs == nil {
		return errors.New("missing frame receipt field")
	}
	*f = FrameReceipt{uint64(*dec.Status), FrameGasUsed{uint64(*dec.GasUsed.Execution), uint64(*dec.GasUsed.State)}, dec.Logs}
	return f.check()
}

func (f FrameReceipt) check() error {
	if f.Status > FrameStatusSkipped || (f.Status != ReceiptStatusSuccessful && (f.GasUsed.State != 0 || len(f.Logs) != 0)) || (f.Status == FrameStatusSkipped && f.GasUsed.Execution != 0) {
		return errors.New("invalid frame receipt outcome")
	}
	for _, l := range f.Logs {
		if l == nil || len(l.Topics) > 4 {
			return errors.New("invalid frame receipt log")
		}
	}
	return nil
}

type frameReceiptRLP struct {
	CumulativeGasUsed uint64
	Payer             common.Address
	Frames            frameOutcomes
}

type frameOutcomes []FrameReceipt

func (frames *frameOutcomes) DecodeRLP(s *rlp.Stream) error {
	if _, err := s.List(); err != nil {
		return err
	}
	var out frameOutcomes
	for s.MoreDataInList() {
		if len(out) == maxFrameCount {
			return errors.New("too many receipt frames")
		}
		var frame FrameReceipt
		if err := s.Decode(&frame); err != nil {
			return err
		}
		out = append(out, frame)
	}
	if err := s.ListEnd(); err != nil {
		return err
	}
	*frames = out
	return nil
}

// SetFrameResults makes the nested logs authoritative. The flat view shares
// their pointers so derived indices cannot drift between RPC projections.
func (r *Receipt) SetFrameResults(payer common.Address, frames []FrameReceipt) error {
	if len(frames) == 0 || len(frames) > maxFrameCount {
		return errors.New("invalid receipt frame count")
	}
	logs := make([]*Log, 0)
	seen := make(map[*Log]struct{})
	status := ReceiptStatusSuccessful
	for i, frame := range frames {
		if err := frame.check(); err != nil {
			return fmt.Errorf("frame %d: %w", i, err)
		}
		if frame.Status != ReceiptStatusSuccessful {
			status = ReceiptStatusFailed
		}
		for _, l := range frame.Logs {
			// A single log instance can only hold one block-global index.
			// Distinct events with identical payloads are legitimate.
			if _, exists := seen[l]; exists {
				return errors.New("log instance reused across frame receipt")
			}
			seen[l] = struct{}{}
			if l.Topics == nil {
				l.Topics = []common.Hash{}
			}
			logs = append(logs, l)
		}
	}
	r.Type, r.PostState, r.Status = FrameTxType, nil, status
	r.ContractAddress = common.Address{}
	r.Payer, r.FrameReceipts, r.Logs = &payer, frames, logs
	r.Bloom = CreateBloom(r)
	return nil
}

func sameFrameLog(a, b *Log) bool {
	return a == b || a != nil && b != nil && a.Address == b.Address && a.BlockNumber == b.BlockNumber &&
		a.TxHash == b.TxHash && a.TxIndex == b.TxIndex && a.BlockHash == b.BlockHash &&
		a.Index == b.Index && a.BlockTimestamp == b.BlockTimestamp && a.Removed == b.Removed && slices.Equal(a.Topics, b.Topics) && bytes.Equal(a.Data, b.Data)
}

func (r *Receipt) checkFrameProjection(fromJSON bool) error {
	if r.Type != FrameTxType || r.Payer == nil || len(r.FrameReceipts) == 0 || len(r.FrameReceipts) > maxFrameCount || len(r.PostState) != 0 {
		return errors.New("missing or invalid frame receipt metadata")
	}
	next := 0
	status := ReceiptStatusSuccessful
	for i, f := range r.FrameReceipts {
		if err := f.check(); err != nil {
			return fmt.Errorf("frame %d: %w", i, err)
		}
		if f.Status != ReceiptStatusSuccessful {
			status = ReceiptStatusFailed
		}
		for _, log := range f.Logs {
			if next >= len(r.Logs) || log != r.Logs[next] && (!fromJSON || !sameFrameLog(log, r.Logs[next])) {
				return errors.New("frame log projection mismatch")
			}
			next++
		}
	}
	if next != len(r.Logs) || status != r.Status {
		return errors.New("frame receipt summary mismatch")
	}
	return nil
}

// ValidateFrameResults binds the final journal to the signed limits and
// atomic groups. A successful prefix of a reverted group cannot retain logs.
func (r *Receipt) ValidateFrameResults(tx *Transaction) error {
	if err := r.checkFrameProjection(false); err != nil {
		return err
	}
	if r.Bloom != CreateBloom(r) {
		return errors.New("frame receipt bloom mismatch")
	}
	envelope, ok := tx.inner.(*FrameTx)
	if !ok || len(envelope.Frames) != len(r.FrameReceipts) {
		return errors.New("transaction and receipt frame count mismatch")
	}
	group, skipping := 0, false
	for i, f := range envelope.Frames {
		out := r.FrameReceipts[i]
		if skipping != (out.Status == FrameStatusSkipped) || out.GasUsed.Execution > f.ExecutionGas || out.GasUsed.State > f.StateGas {
			return fmt.Errorf("frame %d: invalid skip or gas usage", i)
		}
		if (f.Mode == FrameModeVerify || f.Mode == FrameModeProof) && out.Status != ReceiptStatusSuccessful ||
			f.Mode == FrameModeProof && (out.GasUsed.Execution != f.ExecutionGas || len(out.Logs) != 0) {
			return fmt.Errorf("frame %d: invalid verification outcome", i)
		}
		if out.Status == ReceiptStatusFailed {
			for _, prior := range r.FrameReceipts[group:i] {
				if prior.GasUsed.State != 0 || len(prior.Logs) != 0 {
					return fmt.Errorf("frame %d: reverted group retained state or logs", i)
				}
			}
			skipping = true
		}
		if f.Flags&FrameAtomicBatch == 0 {
			group, skipping = i+1, false
		}
	}
	return nil
}

func (r *Receipt) encodeFrame(w *bytes.Buffer) error {
	if err := r.checkFrameProjection(false); err != nil {
		return err
	}
	w.WriteByte(FrameTxType)
	return rlp.Encode(w, frameReceiptRLP{r.CumulativeGasUsed, *r.Payer, r.FrameReceipts})
}

func (r *Receipt) decodeFrame(payload []byte) error {
	var data frameReceiptRLP
	if err := rlp.DecodeBytes(payload, &data); err != nil {
		return err
	}
	out := Receipt{CumulativeGasUsed: data.CumulativeGasUsed}
	if err := out.SetFrameResults(data.Payer, data.Frames); err != nil {
		return err
	}
	*r = out
	return nil
}

// Retain a single flat log stream in the database. The counts below
// partition it without storing duplicate log values or derived indices.
// Keep the same three storage columns used by rawdb.ReadLogs. The marker
// plus the shortest legal encoded payload (29 bytes) always exceeds the
// 32-byte pre-Byzantium root, even if that root starts with the same bytes.
var storedFramePrefix = []byte{'S', 'Y', 'S', FrameTxType}

type storedFrameReceipt struct {
	Payer   common.Address
	Results []storedFrameResult
}

type storedFrameResult struct {
	Status   uint64
	GasUsed  FrameGasUsed
	LogCount uint64
}

func (r *Receipt) frameStorage() ([]byte, error) {
	if err := r.checkFrameProjection(false); err != nil {
		return nil, err
	}
	stored := &storedFrameReceipt{Payer: *r.Payer, Results: make([]storedFrameResult, len(r.FrameReceipts))}
	for i, f := range r.FrameReceipts {
		stored.Results[i] = storedFrameResult{f.Status, f.GasUsed, uint64(len(f.Logs))}
	}
	var out bytes.Buffer
	out.Write(storedFramePrefix)
	if err := rlp.Encode(&out, stored); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (r *Receipt) restoreFrames(data []byte) error {
	if !bytes.HasPrefix(data, storedFramePrefix) {
		return errors.New("unknown stored receipt prefix")
	}
	var stored storedFrameReceipt
	if err := rlp.DecodeBytes(data[len(storedFramePrefix):], &stored); err != nil {
		return err
	}
	if len(stored.Results) == 0 || len(stored.Results) > maxFrameCount {
		return errors.New("invalid stored frame receipt")
	}
	frames := make([]FrameReceipt, len(stored.Results))
	rest := r.Logs
	for i, f := range stored.Results {
		if f.LogCount > uint64(len(rest)) {
			return errors.New("invalid stored frame log count")
		}
		frames[i] = FrameReceipt{f.Status, f.GasUsed, rest[:f.LogCount:f.LogCount]}
		rest = rest[f.LogCount:]
	}
	if len(rest) != 0 {
		return errors.New("unassigned stored frame logs")
	}
	return r.SetFrameResults(stored.Payer, frames)
}
