// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

// SYSCOIN: NEVM compatibility and lifecycle controls.
package eth

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/go-zeromq/zmq4"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

func nevmConnectTestPayload(t *testing.T, pair *types.NEVMBlockConnect) []byte {
	t.Helper()
	data, err := rlp.EncodeToBytes(pair.Block)
	if err != nil {
		t.Fatal(err)
	}
	sysHash := common.BytesToHash([]byte(pair.Sysblockhash))
	payload := wire.NEVMBlockWire{
		NEVMBlockHash: pair.Block.Hash().Bytes(),
		TxRoot:        pair.Block.TxHash().Bytes(),
		ReceiptRoot:   pair.Block.ReceiptHash().Bytes(),
		NEVMBlockData: data,
		SYSBlockHash:  sysHash[:],
		Diff:          *pair.Diff,
		BTCPrevHash:   pair.BTCPrevHash[:],
	}
	for _, hash := range pair.VersionHashes {
		payload.VersionHashes = append(payload.VersionHashes, hash[:])
	}
	var encoded bytes.Buffer
	if err := payload.Serialize(&encoded); err != nil {
		t.Fatal(err)
	}
	return encoded.Bytes()
}

func nevmConnectTestReply(t *testing.T, eth *Ethereum) func(string, []byte) string {
	t.Helper()
	server := NewZMQRep(nil, eth, "tcp://127.0.0.1:0")
	if err := server.InitZMQListener(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	client := zmq4.NewReq(ctx, zmq4.WithTimeout(5*time.Second))
	t.Cleanup(func() { client.Close() })
	if err := client.Dial("tcp://" + server.rep.Addr().String()); err != nil {
		t.Fatal(err)
	}
	return func(topic string, payload []byte) string {
		t.Helper()
		if err := client.SendMulti(zmq4.NewMsgFrom([]byte(topic), payload)); err != nil {
			t.Fatal(err)
		}
		reply, err := client.Recv()
		if err != nil {
			t.Fatal(err)
		}
		if len(reply.Frames) != 2 || string(reply.Frames[0]) != topic {
			t.Fatalf("unexpected %s response framing: %q", topic, reply.Frames)
		}
		return string(reply.Frames[1])
	}
}

// Compute the expected display order independently of the production encoder.
func nevmConnectTestInvalidReply(pair *types.NEVMBlockConnect) string {
	nevmHash := pair.Block.Hash()
	sysHash := common.BytesToHash([]byte(pair.Sysblockhash))
	for i := 0; i < common.HashLength/2; i++ {
		nevmHash[i], nevmHash[31-i] = nevmHash[31-i], nevmHash[i]
		sysHash[i], sysHash[31-i] = sysHash[31-i], sysHash[i]
	}
	return "invalid:" + hex.EncodeToString(nevmHash[:]) + ":" + hex.EncodeToString(sysHash[:])
}

func TestNEVMConnectResultRequiresIdentifiedConsensusFailure(t *testing.T) {
	block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(1)})
	pair := makeNEVMConnect(block, common.HexToHash("0x1234").Bytes())
	invalid := fmt.Errorf("wrapped: %w", consensus.MarkInvalidBlock(errors.New("invalid gas used")))
	for _, test := range []struct {
		name  string
		err   error
		index int
		pairs []*types.NEVMBlockConnect
	}{
		{"unmarked", errors.New("invalid:abc:def"), 0, []*types.NEVMBlockConnect{pair}},
		{"unknown", errors.New("unexpected storage error"), 0, []*types.NEVMBlockConnect{pair}},
		{"future", consensus.ErrFutureBlock, 0, []*types.NEVMBlockConnect{pair}},
		{"ancestor", consensus.ErrUnknownAncestor, 0, []*types.NEVMBlockConnect{pair}},
		{"pruned", consensus.ErrPrunedAncestor, 0, []*types.NEVMBlockConnect{pair}},
		{"negative-index", invalid, -1, []*types.NEVMBlockConnect{pair}},
		{"past-end-index", invalid, 1, []*types.NEVMBlockConnect{pair}},
		{"missing-index", invalid, 0, nil},
		{"missing-pair", invalid, 0, []*types.NEVMBlockConnect{nil}},
		{"malformed-pair-hash", invalid, 0, []*types.NEVMBlockConnect{makeNEVMConnect(block, []byte{1})}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := nevmConnectResult(nevmInsertError(test.err, test.index, test.pairs)); got != "error:"+test.err.Error() {
				t.Fatalf("unproven failure classified as %q", got)
			}
		})
	}
	err := nevmInsertError(invalid, 0, []*types.NEVMBlockConnect{pair})
	if !errors.Is(err, invalid) {
		t.Fatal("pair identity wrapper lost its underlying error")
	}
	if got := nevmConnectResult(fmt.Errorf("outer: %w", err)); got != nevmConnectTestInvalidReply(pair) {
		t.Fatalf("identified consensus failure: %q", got)
	}
	// A marker without an established pair must remain operational at the wire.
	if got := nevmConnectResult(invalid); got != "error:"+invalid.Error() {
		t.Fatalf("unpaired marker: %q", got)
	}
}

func TestNEVMConnectWireContract(t *testing.T) {
	eth, genesis, engine := newNEVMPairTestEthereum(t, true)
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 1, nil)
	defer genDB.Close()
	reply := nevmConnectTestReply(t, eth)
	for _, command := range []string{"\x0fconnect-pair-v1", "connect-pair-v1", "\x0econnect-pair-v1", "\x0fconnect-pair-v1\x00", "\x0aconnect-v1", "\x0apayload-v1", "connect-v1", "payload-v1", "\x09connect-v1", "\x09payload-v1", "\x0aconnect-v1\x00", "\x0apayload-v1\x00", "\x06status", "\x04ping"} {
		want := "ack"
		if command == "\x0fconnect-pair-v1" {
			want = "connect-pair-v1"
		} else if command == "\x0aconnect-v1" {
			want = "connect-pair-v1-required"
		} else if command == "\x0apayload-v1" {
			want = "payload-v1"
		}
		if got := reply("nevmcomms", []byte(command)); got != want {
			t.Fatalf("comms %q returned %q, want %q", command, got, want)
		}
	}
	pair := makeNEVMConnect(blocks[0], common.HexToHash("0x123456").Bytes())
	payload := nevmConnectTestPayload(t, pair)
	// SYSCOIN: Old block delivery cannot change the pair before a positioned retry.
	if got := reply("nevmconnect", payload); got != "unknown-topic" {
		t.Fatalf("old import returned %q", got)
	}
	if eth.blockchain.CurrentBlock().Number.Uint64() != 0 || len(eth.blockConnectBuffer) != 0 || len(eth.blockchain.ReadSYSHash(1)) != 0 {
		t.Fatal("unpaired delivery changed the import state")
	}
	// Exercise an empty body after the position prefix has been decoded.
	if got := (&ZMQRep{eth: eth}).handleNEVMConnectPair(nevmTestPositionedPayload(1, common.Hash{}, nil)); got != "error:EOF" {
		t.Fatalf("empty payload failure returned %q", got)
	}
	for _, input := range [][]byte{[]byte("invalid:untrusted-payload"), payload[:len(payload)/2]} {
		if got := (&ZMQRep{eth: eth}).handleNEVMConnectPair(nevmTestPositionedPayload(1, common.Hash{}, input)); !strings.HasPrefix(got, "error:") {
			t.Fatalf("payload failure returned %q", got)
		}
	}
	for i := 0; i < 2; i++ {
		if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, payload)); got != "connected" {
			t.Fatalf("valid connect/retry %d: %q", i, got)
		}
	}
	if eth.blockchain.CurrentBlock().Hash() != pair.Block.Hash() || !bytes.Equal(eth.blockchain.ReadSYSHash(1), []byte(pair.Sysblockhash)) {
		t.Fatal("successful connect did not commit the exact pair")
	}
}

func TestNEVMConnectWireHeaderInvalidPair(t *testing.T) {
	for _, candidateOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("candidate-only-%v", candidateOnly), func(t *testing.T) {
			eth, genesis, engine := newNEVMPairTestEthereum(t, true)
			genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 1, func(_ int, b *core.BlockGen) {
				b.SetExtra(bytes.Repeat([]byte{1}, int(params.MaximumExtraDataSize)+1))
			})
			defer genDB.Close()
			sysHash := common.HexToHash("0x123456").Bytes()
			if candidateOnly {
				sysHash = nil
			}
			pair := makeNEVMConnect(blocks[0], sysHash)
			reply := nevmConnectTestReply(t, eth)
			if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, pair))); got != nevmConnectTestInvalidReply(pair) {
				t.Fatalf("header rejection returned %q, want %q", got, nevmConnectTestInvalidReply(pair))
			}
			if eth.blockchain.CurrentBlock().Number.Uint64() != 0 || len(eth.blockConnectBuffer) != 0 {
				t.Fatal("rejected header changed the head or retained a buffered candidate")
			}
		})
	}
}

func TestNEVMConnectBufferedFailureIdentifiesEarlierPair(t *testing.T) {
	eth, genesis, engine := newNEVMPairTestEthereum(t, false)
	batchSize = 3
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 3, func(i int, b *core.BlockGen) {
		if i == 1 {
			b.SetExtra(bytes.Repeat([]byte{1}, int(params.MaximumExtraDataSize)+1))
		}
	})
	defer genDB.Close()
	reply := nevmConnectTestReply(t, eth)
	pairs := make([]*types.NEVMBlockConnect, len(blocks))
	for i, block := range blocks {
		pairs[i] = makeNEVMConnect(block, common.BytesToHash([]byte{0xaa, byte(i + 1)}).Bytes())
		want := "connected"
		if i == 2 {
			want = nevmConnectTestInvalidReply(pairs[1])
		}
		var parent common.Hash
		if i > 0 {
			parent = common.BytesToHash([]byte(pairs[i-1].Sysblockhash))
		}
		if got := reply("nevmconnectpair", nevmTestPositionedPayload(uint64(i+1), parent, nevmConnectTestPayload(t, pairs[i]))); got != want {
			t.Fatalf("connect %d returned %q, want %q", i, got, want)
		}
	}
	if len(eth.blockConnectBuffer) != 0 || eth.blockchain.CurrentBlock().Hash() != blocks[0].Hash() {
		t.Fatal("failed buffered import did not drop its batch and retain the committed prefix")
	}
}

type nevmHeaderResultEngine struct {
	consensus.Engine
	err error
}

func (e *nevmHeaderResultEngine) VerifyHeader(consensus.ChainHeaderReader, *types.Header) error {
	return e.err
}

func TestNEVMConnectCandidateUnmarkedErrorsRemainOperational(t *testing.T) {
	eth, genesis, engine := newNEVMPairTestEthereum(t, true)
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 1, nil)
	defer genDB.Close()
	verifier := &nevmHeaderResultEngine{Engine: engine}
	eth.engine = verifier
	comms := &ZMQRep{eth: eth}
	payload := nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, makeNEVMConnect(blocks[0], nil)))
	for _, err := range []error{consensus.ErrUnknownAncestor, consensus.ErrFutureBlock, consensus.ErrPrunedAncestor, errors.New("invalid header"), errors.New("local state unavailable")} {
		verifier.err = err
		if got := comms.handleNEVMConnectPair(payload); got != "error:"+err.Error() {
			t.Fatalf("unmarked header failure %v returned %q", err, got)
		}
	}
	verifier.err = nil
	if got := comms.handleNEVMConnectPair(payload); got != "connected" {
		t.Fatalf("valid candidate returned %q", got)
	}
	if eth.blockchain.CurrentBlock().Number.Uint64() != 0 || len(eth.blockConnectBuffer) != 0 {
		t.Fatal("candidate validation modified the canonical pair")
	}
}

func TestNEVMConnectStorageFailureWireRetry(t *testing.T) {
	config := *params.AllEthashProtocolChanges
	config.SyscoinBlock = big.NewInt(0)
	genesis := &core.Genesis{BaseFee: big.NewInt(params.InitialBaseFee), Config: &config}
	engine := ethash.NewFaker()
	db := &disconnectTestDB{Database: newNEVMTestMemoryDatabase()}
	t.Cleanup(func() { db.Close() })
	chain, err := core.NewBlockChain(db, genesis, engine, core.DefaultConfig().WithStateScheme(rawdb.HashScheme))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(chain.Stop)
	// SYSCOIN: isolate the canonical write failure from baseline maintenance.
	if err := chain.SyncSyscoinPair(0, common.Hash{}.Bytes()); err != nil {
		t.Fatal(err)
	}
	eth := &Ethereum{blockchain: chain, chainDb: db, engine: engine, handler: &handler{peers: &peerSet{}}}
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 1, nil)
	defer genDB.Close()
	pair := makeNEVMConnect(blocks[0], common.HexToHash("0x123456").Bytes())
	payload := nevmConnectTestPayload(t, pair)
	reply := nevmConnectTestReply(t, eth)
	writeErr := errors.New("injected canonical write failure")
	db.mu.Lock()
	db.afterWrite = func() { db.fail = writeErr }
	db.mu.Unlock()
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, payload)); !strings.HasPrefix(got, "error:") || !strings.Contains(got, writeErr.Error()) {
		t.Fatalf("storage failure returned %q", got)
	}
	db.mu.Lock()
	db.fail, db.afterWrite = nil, nil
	db.mu.Unlock()
	// SYSCOIN: synchronize fixture reads with the listener's buffer mutations.
	eth.bufferLock.Lock()
	buffered := len(eth.blockConnectBuffer)
	eth.bufferLock.Unlock()
	if chain.CurrentBlock().Number.Uint64() != 0 || rawdb.ReadHeadBlockHash(db) != blocks[0].ParentHash() || len(chain.ReadSYSHash(1)) != 0 || buffered != 0 {
		t.Fatal("failed connect published a pair or retained its failed candidate")
	}
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, payload)); got != "connected" {
		t.Fatalf("same candidate retry returned %q", got)
	}
	if chain.CurrentBlock().Hash() != pair.Block.Hash() || !bytes.Equal(chain.ReadSYSHash(1), []byte(pair.Sysblockhash)) {
		t.Fatal("same candidate retry failed to commit its exact pair")
	}
}

// SYSCOIN: every ordinary connect advances the DA index, even for a block
// without version hashes. A local read failure must leave the last pair usable.
func TestNEVMConnectDataHashIndexReadFailureWireRetry(t *testing.T) {
	db := &disconnectTestDB{Database: newNEVMTestMemoryDatabase()}
	eth, genesis, engine := newNEVMPairTestEthereumWithDB(t, true, db)
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 2, nil)
	defer genDB.Close()
	reply := nevmConnectTestReply(t, eth)
	prev := makeNEVMConnect(blocks[0], common.HexToHash("0x101").Bytes())
	dataHash := common.HexToHash("0xda")
	prev.VersionHashes = []*common.Hash{&dataHash}
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, prev))); got != "connected" {
		t.Fatalf("previous pair: %q", got)
	}
	indexKey := []byte("datahash-index-state")
	prevIndex, err := db.Get(indexKey)
	if err != nil {
		t.Fatal(err)
	}
	next := makeNEVMConnect(blocks[1], common.HexToHash("0x102").Bytes())
	payload := nevmConnectTestPayload(t, next)
	readErr := errors.New("DA index temporarily unreadable")
	db.readMu.Lock()
	db.readKey, db.readErr = indexKey, readErr
	db.readMu.Unlock()
	got := reply("nevmconnectpair", nevmTestPositionedPayload(2, common.BytesToHash([]byte(prev.Sysblockhash)), payload))
	db.readMu.Lock()
	hits := db.readHits
	db.readKey, db.readErr = nil, nil
	db.readMu.Unlock()
	if hits != 1 || !strings.HasPrefix(got, "error:") || !strings.Contains(got, readErr.Error()) {
		t.Fatalf("index read failure: hits=%d reply=%q", hits, got)
	}
	if eth.blockchain.CurrentBlock().Hash() != prev.Block.Hash() || rawdb.ReadHeadBlockHash(db) != prev.Block.Hash() ||
		!bytes.Equal(rawdb.ReadSYSHash(db, 1), []byte(prev.Sysblockhash)) || len(eth.blockchain.ReadSYSHash(2)) != 0 || len(rawdb.ReadSYSHash(db, 2)) != 0 {
		t.Fatal("index read failure changed the canonical pair")
	}
	if index, err := db.Get(indexKey); err != nil || !bytes.Equal(index, prevIndex) || len(rawdb.ReadDataHash(db, dataHash)) == 0 {
		t.Fatalf("previous DA index or membership changed: index=%x err=%v", index, err)
	}
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(2, common.BytesToHash([]byte(prev.Sysblockhash)), payload)); got != "connected" {
		t.Fatalf("same empty-DA candidate retry: %q", got)
	}
	if eth.blockchain.CurrentBlock().Hash() != next.Block.Hash() || rawdb.ReadHeadBlockHash(db) != next.Block.Hash() ||
		!bytes.Equal(rawdb.ReadSYSHash(db, 2), []byte(next.Sysblockhash)) {
		t.Fatal("retry failed to publish the exact pair")
	}
	index, err := db.Get(indexKey)
	if err != nil || len(index) < 9 || binary.BigEndian.Uint64(index[1:9]) != next.Block.NumberU64() ||
		len(rawdb.ReadDataHashesRLP(db, 2)) == 0 || len(rawdb.ReadDataHash(db, dataHash)) == 0 {
		t.Fatalf("retry did not advance the DA index and preserve membership: index=%x err=%v", index, err)
	}
}

func nevmTestPositionedPayload(number uint64, parent common.Hash, body []byte) []byte {
	payload := binary.LittleEndian.AppendUint64(nil, number)
	payload = append(payload, parent[:]...)
	return append(payload, body...)
}

func TestNEVMConnectPairWire(t *testing.T) {
	eth, genesis, engine := newNEVMPairTestEthereum(t, false)
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 3, nil)
	defer genDB.Close()
	reply := nevmConnectTestReply(t, eth)
	zero := common.Hash{}
	sys1, sys2, sys3 := common.HexToHash("0xa123"), common.HexToHash("0xb456"), common.HexToHash("0xc789")
	candidate := func(i int, sys common.Hash) []byte {
		return nevmConnectTestPayload(t, makeNEVMConnect(blocks[i], sys.Bytes()))
	}
	check := func(number uint64, parent common.Hash, body []byte, expected string) {
		t.Helper()
		got := reply("nevmconnectpair", nevmTestPositionedPayload(number, parent, body))
		if !strings.HasPrefix(got, expected) {
			t.Fatalf("position #%d parent %x: got %q want %q", number, parent, got, expected)
		}
	}
	first := candidate(0, sys1)
	if got := reply("nevmconnectpair", make([]byte, 39)); !strings.HasPrefix(got, "error:") {
		t.Fatalf("short pair prefix: %q", got)
	}
	// A restarted Geth at genesis can build a locally valid EVM #1. It cannot
	// accept it as Core's seventh execution block, even with zero child SYS.
	check(7, sys3, first, "error:")
	check(7, sys3, candidate(0, zero), "error:")
	check(1, sys3, first, "error:")
	check(1, zero, candidate(1, sys2), "error:")
	check(0, zero, first, "error:")
	if len(eth.blockConnectBuffer) != 0 || eth.timeLastBlock != 0 || eth.blockchain.CurrentBlock().Number.Uint64() != 0 {
		t.Fatal("mismatched requests changed the head, buffer or timestamp")
	}
	check(1, zero, candidate(0, zero), "connected")
	check(1, zero, first, "connected")
	check(1, zero, first, "connected")
	second := candidate(1, sys2)
	check(2, zero, second, "error:")
	check(2, sys3, second, "error:")
	check(2, sys1, second, "connected")
	check(2, sys3, second, "error:")
	check(2, sys1, second, "connected")
	if len(eth.blockConnectBuffer) != 2 {
		t.Fatal("buffer did not retain exactly the two admitted pairs")
	}
	if err := eth.flushBufferedBlocks(); err != nil {
		t.Fatal(err)
	}
	check(2, sys3, second, "error:")
	check(2, sys1, second, "connected")
	third := candidate(2, sys3)
	check(3, sys1, third, "error:")
	check(3, sys2, third, "connected")
	// Retrying the lone buffered tip must find its parent on disk.
	check(3, sys1, third, "error:")
	check(3, sys2, third, "connected")
	if len(eth.blockConnectBuffer) != 1 || !bytes.Equal(eth.blockchain.ReadSYSHash(2), sys2[:]) {
		t.Fatal("guarded retry changed the persisted predecessor or buffer")
	}
}

func TestNEVMConnectPairGuardsPayloadClassification(t *testing.T) {
	eth, genesis, engine := newNEVMPairTestEthereum(t, true)
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 1, nil)
	defer genDB.Close()
	reply := nevmConnectTestReply(t, eth)
	pair := makeNEVMConnect(blocks[0], common.HexToHash("0x123456").Bytes())
	var payload wire.NEVMBlockWire
	if err := payload.Deserialize(bytes.NewReader(nevmConnectTestPayload(t, pair))); err != nil {
		t.Fatal(err)
	}
	payload.NEVMBlockData = []byte{0xff}
	var buf bytes.Buffer
	if err := payload.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	// The same bad body has a classified error only at Core's correct prefix.
	for _, number := range []uint64{1, 7} {
		want := nevmPayloadTestReply(t, buf.Bytes())
		if number == 7 {
			want = "error:"
		}
		got := reply("nevmconnectpair", nevmTestPositionedPayload(number, common.Hash{}, buf.Bytes()))
		if !strings.HasPrefix(got, want) {
			t.Fatalf("NEVM #%d: got %q want %q", number, got, want)
		}
	}
}

func TestNEVMConnectPairRechecksBufferedPredecessorAtImport(t *testing.T) {
	eth, genesis, engine := newNEVMPairTestEthereum(t, false)
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 2, nil)
	defer genDB.Close()
	sysA, sysB, child := common.HexToHash("0xa1"), common.HexToHash("0xb1"), common.HexToHash("0xa2")
	reply := nevmConnectTestReply(t, eth)
	connect := func(i int, sys, parent common.Hash) {
		t.Helper()
		body := nevmConnectTestPayload(t, makeNEVMConnect(blocks[i], sys.Bytes()))
		if got := reply("nevmconnectpair", nevmTestPositionedPayload(uint64(i+1), parent, body)); got != "connected" {
			t.Fatalf("connect #%d: %q", i+1, got)
		}
	}
	connect(0, sysA, common.Hash{})
	if err := eth.flushBufferedBlocks(); err != nil {
		t.Fatal(err)
	}
	connect(1, child, sysA)
	// Simulate the applied pair changing during the buffering interval, even
	// though the EVM header, height and state remain identical.
	if err := eth.blockchain.DisconnectSyscoinBlock(makeNEVMDisconnect(sysA[:])); err != nil {
		t.Fatal(err)
	}
	blocks[0].NevmBlockConnect = makeNEVMConnect(blocks[0], sysB[:])
	if _, err := eth.blockchain.InsertChain(blocks[:1]); err != nil {
		t.Fatal(err)
	}
	if got := nevmFlushResult(eth.flushBufferedBlocks()); !strings.HasPrefix(got, "flush-failed:") {
		t.Fatalf("accepted stale buffered predecessor: %q", got)
	}
	if eth.blockchain.CurrentBlock().Number.Uint64() != 1 ||
		!bytes.Equal(eth.blockchain.ReadSYSHash(1), sysB[:]) || len(eth.blockchain.ReadSYSHash(2)) != 0 {
		t.Fatal("stale admission changed the replacement branch")
	}
}
