// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package podaproof

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPublishedProof(t *testing.T) {
	data, err := os.ReadFile("testdata/core-publication.json")
	if err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString("011e331cf60057c9018eb708577e8810026f49fab65a4f191eaee62d3e7441b4f0")
	if err != nil {
		t.Fatal(err)
	}
	var p Publication
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	got, err := p.Verify(key)
	if err != nil {
		t.Fatal(err)
	}
	if got.CoreHash.String() != "34799dffe6d5fadcd714df379c71ea322240d7fe83a58ebeb029302235142b19" || got.TxID.String() != "0cf253c5e802cbe3a335450f44e763a5ba9931909793db675c1a8347c5fd2dc6" || !bytes.Equal(got.NEVMHash[:], bytes.Repeat([]byte{0x10}, 32)) || !bytes.Equal(got.TxRoot[:], bytes.Repeat([]byte{0x20}, 32)) || !bytes.Equal(got.ReceiptRoot[:], bytes.Repeat([]byte{0x30}, 32)) {
		t.Fatal("wrong Core publication commitments")
	}

	for name, change := range map[string]func(*Publication){
		"different Core header":      func(r *Publication) { r.Header = "00" + r.Header[2:] },
		"different Merkle leaf":      func(r *Publication) { r.Siblings[2] = strings.Repeat("ff", 32) },
		"duplicate final leaf":       func(r *Publication) { r.Siblings = append(r.Siblings, r.Siblings[2]) },
		"different Core transaction": func(r *Publication) { r.Transaction = r.Transaction[:len(r.Transaction)-2] + "01" },
		"wrong transaction index":    func(r *Publication) { r.Index = 2 },
		"false coinbase":             func(r *Publication) { r.Coinbase = r.Transaction },
		"trailing tx bytes":          func(r *Publication) { r.Transaction += "ab" },
	} {
		t.Run(name, func(t *testing.T) {
			var record Publication
			if err := json.Unmarshal(data, &record); err != nil {
				t.Fatal(err)
			}
			change(&record)
			if _, err := record.Verify(key); err == nil {
				t.Fatal("accepted invalid publication")
			}
		})
	}
	other := bytes.Clone(key)
	other[1] ^= 1
	if _, err := p.Verify(other); err == nil {
		t.Fatal("accepted different publication key")
	}
}
