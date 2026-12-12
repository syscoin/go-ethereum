package podaproof

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/ethereum/go-ethereum/common"
)

func TestCompactCoreReference(t *testing.T) {
	var pub Publication
	b, err := os.ReadFile("testdata/core-publication.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &pub); err != nil {
		t.Fatal(err)
	}
	tx, err := strippedTx(pub.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	pl, err := firstCorePayload(tx)
	if err != nil {
		t.Fatal(err)
	}
	var key [33]byte
	copy(key[:], pl[1:])
	want, err := pub.Verify(key[:])
	if err != nil {
		t.Fatal(err)
	}
	batch := common.HexToHash("0x1234")
	wire, err := pub.Calldata(77, key, batch)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeReference(wire)
	if err != nil || got.Height != 77 || got.Batch != batch || got.Key != key || *got.Publication != *want {
		t.Fatalf("reference: %v %v", got, err)
	}
	for _, index := range []int{0, 4, 36, 131, 132, 156, len(wire) - 1} {
		bad := bytes.Clone(wire)
		bad[index] ^= 1
		if _, err := DecodeReference(bad); err == nil {
			t.Fatalf("accepted damaged declaration at byte %d", index)
		}
	}
	if _, err = DecodeReference(append(wire, 0)); err == nil {
		t.Fatal("accepted trailing byte")
	}
	for _, index := range []uint32{0, 1, 2} {
		path := []chainhash.Hash{}
		if _, ok := branchRoot(chainhash.Hash{}, index, 3, path); ok {
			t.Fatal("accepted truncated Merkle path")
		}
	}
}

func TestColdContentArchive(t *testing.T) {
	a := Archive(t.TempDir())
	b, err := Pack([]byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	key := VersionHash(b)
	if _, err = a.Read(key); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing %v", err)
	}
	if err = a.Store(b, key); err != nil {
		t.Fatal(err)
	}
	cold := Archive(string(a))
	got, err := cold.Read(key)
	if err != nil || !bytes.Equal(got, b) {
		t.Fatalf("cold archive: %x %v", got, err)
	}
	if err = os.WriteFile(a.blobPath(key), []byte("truncated"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = cold.Read(key); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("corruption %v", err)
	}
}
