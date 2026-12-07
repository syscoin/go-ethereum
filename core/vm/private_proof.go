// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package vm

import (
	"bytes"
	"errors"
)

type privateProofWire struct{}

// Each call can return up to 2 MiB. Reference validation and the archive read
// are priced separately once at the transaction boundary.
func (privateProofWire) RequiredGas([]byte) uint64 { return 200_000 }

func (privateProofWire) Run(input []byte, interpreter *EVMInterpreter) ([]byte, error) {
	tx := &interpreter.evm.TxContext
	if len(tx.PrivateProofWire) == 0 || !bytes.Equal(input, tx.PrivateProofKey[:]) {
		return nil, errors.New("no matching authenticated private proof in this transaction")
	}
	return tx.PrivateProofWire, nil
}
