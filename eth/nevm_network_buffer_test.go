// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

// SYSCOIN: NEVM compatibility and lifecycle controls.
package eth

import (
	"errors"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/downloader"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/params"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

func newNEVMNetworkBufferEthereum(t *testing.T, gate *nevmDiscoveryStartupGate) (*Ethereum, *node.Node, <-chan downloader.SyncEvent, []*types.NEVMBlockConnect) {
	t.Helper()
	p2pConfig := p2p.Config{ListenAddr: "127.0.0.1:0", DiscAddr: "127.0.0.1:0", DiscoveryV5: true, MaxPeers: 4}
	// SYSCOIN: imports establish a durable baseline, including in this fixture.
	stack, err := node.New(&node.Config{DataDir: t.TempDir(), P2P: p2pConfig})
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatal(err)
	}
	contract := common.HexToAddress("0x7777")
	chainConfig := *params.AllEthashProtocolChanges
	chainConfig.SyscoinBlock = big.NewInt(0)
	genesis := &core.Genesis{Config: &chainConfig, GasLimit: 30_000_000,
		BaseFee: big.NewInt(params.InitialBaseFee), Alloc: make(types.GenesisAlloc)}
	genesis.Alloc[crypto.PubkeyToAddress(key.PublicKey)] = types.Account{Balance: new(big.Int).Exp(big.NewInt(10), big.NewInt(20), nil)}
	genesis.Alloc[contract] = types.Account{Code: common.FromHex("0x60006000a000"), Balance: new(big.Int)} // LOG0, STOP.
	config := ethconfig.Defaults
	config.Genesis, config.SyncMode = genesis, ethconfig.FullSync
	config.TrieCleanCache, config.TrieDirtyCache, config.SnapshotCache = 16, 16, 0
	config.TxPool.Journal, config.BlobPool.Datadir = "", ""
	config.TxPool.NoLocals, config.LogNoHistory = true, true
	config.EthDiscoveryURLs, config.SnapDiscoveryURLs = nil, nil
	config.NEVMPubEP = "tcp://127.0.0.1:0"
	eth, err := New(stack, &config)
	if err != nil {
		stack.Close()
		t.Fatal(err)
	}
	done := nevmCompletionEvents(t, eth)
	if gate != nil {
		eth.p2pServer.Logger = log.NewLogger(gate)
	}
	t.Cleanup(func() { stack.Close() })
	if err := stack.Start(); err != nil {
		t.Fatal(err)
	}
	genDB, blocks, _ := core.GenerateChainWithGenesis(genesis, eth.engine, 3, func(i int, b *core.BlockGen) {
		b.SetDifficulty(big.NewInt(1)) // Syscoin's beacon verifier requires difficulty one.
		b.AddTx(types.MustSignNewTx(key, b.Signer(), &types.LegacyTx{
			Nonce: uint64(i), To: &contract, Gas: 100_000, GasPrice: big.NewInt(params.InitialBaseFee),
		}))
	})
	t.Cleanup(func() { genDB.Close() })
	pairs := make([]*types.NEVMBlockConnect, len(blocks))
	for i, block := range blocks {
		pairs[i] = makeNEVMConnect(block, common.BytesToHash([]byte{0x55, byte(i + 1)}).Bytes())
	}
	data := common.HexToHash("0x1111")
	pairs[0].VersionHashes = []*common.Hash{&data}
	pairs[0].BTCPrevHash = common.HexToHash("0x2222")
	pairs[0].Diff.AddedMNNEVM = []wire.NEVMAddressEntry{{Address: common.HexToAddress("0x3333").Bytes(), CollateralHeight: 12}}
	return eth, stack, done, pairs
}

func TestNEVMNetworkBufferFixtureImportsWithExplicitFlush(t *testing.T) {
	eth, _, _, pairs := newNEVMNetworkBufferEthereum(t, nil)
	reply := nevmConnectTestReply(t, eth)
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, pairs[0]))); got != "connected" {
		t.Fatalf("fixture pair admission: %q", got)
	}
	if got := reply("nevmcomms", []byte("\x05flush")); got != "flushed" {
		t.Fatalf("fixture explicit flush: %q", got)
	}
	checkNEVMNetworkBufferCommitted(t, eth, pairs[0])
}

func TestNEVMShutdownReturnsFinalFlushError(t *testing.T) {
	eth, stack, _, pairs := newNEVMNetworkBufferEthereum(t, nil)
	reply := nevmConnectTestReply(t, eth)
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, pairs[0]))); got != "connected" {
		t.Fatalf("buffered pair admission: %q", got)
	}
	checkNEVMFirstPairBuffered(t, eth, pairs[0])
	if err := eth.chainDb.Delete([]byte("datahash-index-state")); err != nil {
		t.Fatal(err)
	}
	err := stack.Close()
	var stopped *node.StopError
	if !errors.As(err, &stopped) {
		t.Fatalf("close did not report a service failure: %v", err)
	}
	serviceErr := stopped.Services[reflect.TypeOf(eth)]
	if serviceErr == nil || !strings.Contains(serviceErr.Error(), "data-hash index is not initialized") {
		t.Fatalf("Ethereum service failed to report the final flush: %v", serviceErr)
	}
	if cliErr := eth.NEVMTerminalError(); cliErr != serviceErr {
		t.Fatalf("CLI shutdown error %v, want lifecycle error %v", cliErr, serviceErr)
	}
	if eth.blockchain.CurrentBlock().Number.Uint64() != 0 || !errors.Is(stack.Close(), node.ErrNodeStopped) {
		t.Fatal("failed final flush advanced the chain or left the node running")
	}
}

// SYSCOIN: preserve the initiating failure if shutdown also reports an error.
func TestNEVMTerminalErrorPreservesPeerStartupFailure(t *testing.T) {
	startupErr := errors.New("peer startup failed")
	eth := &Ethereum{nevmPeerStartupErr: startupErr, nevmShutdownErr: errors.New("final flush failed")}
	if got := eth.NEVMTerminalError(); got != startupErr {
		t.Fatalf("terminal error %v, want %v", got, startupErr)
	}
}

func nevmNetworkStartCommand(number uint64, sysHash []byte) (string, string) {
	text := nevmStartNetworkPrefix + strconv.FormatUint(number, 10) + ":" + encodeSyscoinDisplayHash(sysHash)
	return string([]byte{byte(len(text))}) + text, text
}

func allowNEVMPeerStartup(eth *Ethereum) {
	eth.lock.Lock()
	eth.timeLastBlock = time.Now().Add(-6 * time.Second).Unix()
	eth.lock.Unlock()
}

func checkNEVMFirstPairBuffered(t *testing.T, eth *Ethereum, pair *types.NEVMBlockConnect) {
	t.Helper()
	eth.bufferLock.Lock()
	defer eth.bufferLock.Unlock()
	if eth.blockchain.CurrentBlock().Number.Uint64() != 0 || len(eth.blockConnectBuffer) != 1 ||
		eth.blockConnectBuffer[0].Block.Hash() != pair.Block.Hash() {
		t.Fatal("expected the acknowledged pair to be buffered above genesis")
	}
}

func checkNEVMNetworkBufferCommitted(t *testing.T, eth *Ethereum, pair *types.NEVMBlockConnect) {
	t.Helper()
	block := pair.Block
	count, sysHash, ok := eth.zmqRep.currentNEVMBlockInfo()
	if !ok || count != block.NumberU64() || sysHash != encodeSyscoinDisplayHash([]byte(pair.Sysblockhash)) ||
		eth.blockchain.CurrentBlock().Hash() != block.Hash() {
		t.Fatalf("network activation left the acknowledged pair unapplied: height=%d want=%d", count, block.NumberU64())
	}
	if got := eth.blockchain.ReadSYSHash(block.NumberU64()); string(got) != pair.Sysblockhash {
		t.Fatal("activated pair has no matching SYS metadata")
	}
	receipts := eth.blockchain.GetReceiptsByHash(block.Hash())
	if len(receipts) != 1 || len(receipts[0].Logs) != 1 || receipts[0].Status != types.ReceiptStatusSuccessful ||
		receipts[0].Logs[0].Address != common.HexToAddress("0x7777") {
		t.Fatal("activated pair is missing its executed LOG receipt")
	}
	if len(eth.blockchain.ReadDataHash(common.HexToHash("0x1111"))) == 0 ||
		eth.blockchain.BTCCheckpointIndex(common.HexToHash("0x2222")) != 1 ||
		len(eth.blockchain.GetNEVMAddress(common.HexToAddress("0x3333"))) == 0 {
		t.Fatal("activated pair is missing its paired metadata")
	}
	eth.bufferLock.Lock()
	remaining := len(eth.blockConnectBuffer)
	eth.bufferLock.Unlock()
	if remaining != 0 {
		t.Fatalf("activation left %d acknowledged pairs buffered", remaining)
	}
}

func TestNEVMNetworkActivationDrainsPartialBuffer(t *testing.T) {
	for _, concurrent := range []bool{false, true} {
		name := "settled_tail"
		if concurrent {
			name = "arrival_during_startup"
		}
		t.Run(name, func(t *testing.T) {
			var gate *nevmDiscoveryStartupGate
			if concurrent {
				gate = &nevmDiscoveryStartupGate{entered: make(chan struct{}), release: make(chan struct{})}
			}
			eth, _, done, pairs := newNEVMNetworkBufferEthereum(t, gate)
			reply := nevmConnectTestReply(t, eth)
			if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, pairs[0]))); got != "connected" {
				t.Fatalf("partial pair admission: %q", got)
			}
			checkNEVMFirstPairBuffered(t, eth, pairs[0])
			start, echo := nevmNetworkStartCommand(1, []byte(pairs[0].Sysblockhash))
			if got := reply("nevmcomms", []byte(start)); got != echo {
				t.Fatalf("network startup: %q", got)
			}
			checkNEVMNetworkBufferCommitted(t, eth, pairs[0])
			wrong, _ := nevmNetworkStartCommand(1, []byte(pairs[1].Sysblockhash))
			if got := reply("nevmcomms", []byte(wrong)); !strings.HasPrefix(got, "flush-failed: ") {
				t.Fatalf("duplicate startup accepted a different SYS block at the same height: %q", got)
			}
			if got := reply("nevmcomms", []byte(start)); got != echo {
				t.Fatalf("lost startup reply retry: %q", got)
			}
			allowNEVMPeerStartup(eth)
			last := 0
			if concurrent {
				release := sync.OnceFunc(func() { close(gate.release) })
				defer release()
				select {
				case <-gate.entered:
				case <-time.After(5 * time.Second):
					t.Fatal("network worker did not reach startup gate")
				}
				if got := reply("nevmconnectpair", nevmTestPositionedPayload(2, common.BytesToHash([]byte(pairs[0].Sysblockhash)), nevmConnectTestPayload(t, pairs[1]))); got != "connected" {
					t.Fatalf("pair arriving during startup: %q", got)
				}
				last = 1
				checkNEVMNetworkBufferCommitted(t, eth, pairs[last])
				release()
			}
			select {
			case ev := <-done:
				if ev.Type != downloader.SyncCompleted || ev.Latest == nil || ev.Latest.Hash() != pairs[last].Block.Hash() {
					t.Fatal("network completion must identify the last imported pair")
				}
			case <-time.After(8 * time.Second):
				t.Fatal("network activation did not complete")
			}
			checkNEVMNetworkBufferCommitted(t, eth, pairs[last])
			waitNEVMDiscoveryWorker(t, eth)
			// The following live admission must commit immediately, even though it
			// is another batch smaller than the normal threshold.
			if got := reply("nevmconnectpair", nevmTestPositionedPayload(uint64(last+2), common.BytesToHash([]byte(pairs[last].Sysblockhash)), nevmConnectTestPayload(t, pairs[last+1]))); got != "connected" {
				t.Fatalf("live pair admission: %q", got)
			}
			checkNEVMNetworkBufferCommitted(t, eth, pairs[last+1])
		})
	}
}

func TestNEVMNetworkActivationRejectsInvalidBufferedTail(t *testing.T) {
	eth, _, _, pairs := newNEVMNetworkBufferEthereum(t, nil)
	reply := nevmConnectTestReply(t, eth)
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, pairs[0]))); got != "connected" {
		t.Fatalf("valid prefix admission: %q", got)
	}
	invalid := *pairs[1]
	header := invalid.Block.Header()
	header.Root = common.HexToHash("0xdeadbeef")
	invalid.Block = invalid.Block.WithSeal(header)
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(2, common.BytesToHash([]byte(pairs[0].Sysblockhash)), nevmConnectTestPayload(t, &invalid))); got != "connected" {
		t.Fatalf("invalid tail was not buffered by ordinary admission: %q", got)
	}
	start, echo := nevmNetworkStartCommand(2, []byte(invalid.Sysblockhash))
	if got := reply("nevmcomms", []byte(start)); got != nevmConnectTestInvalidReply(&invalid) {
		t.Fatalf("final drain lost its rejected pair: %q", got)
	}
	checkNEVMNetworkBufferCommitted(t, eth, pairs[0])
	if got := reply("nevmcomms", []byte(start)); !strings.HasPrefix(got, "flush-failed: ") {
		t.Fatalf("retry acknowledged the discarded tail: %q", got)
	}
	eth.bufferLock.Lock()
	requested := eth.networkStartRequested
	eth.bufferLock.Unlock()
	if requested || eth.handler.running.Load() {
		t.Fatal("incomplete batch authorized peer startup")
	}
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(2, common.BytesToHash([]byte(pairs[0].Sysblockhash)), nevmConnectTestPayload(t, pairs[1]))); got != "connected" {
		t.Fatalf("replacement admission: %q", got)
	}
	if got := reply("nevmcomms", []byte(start)); got != echo {
		t.Fatalf("repaired tail failed startup: %q", got)
	}
	checkNEVMNetworkBufferCommitted(t, eth, pairs[1])
}

func TestNEVMNetworkActivationRetriesLocalFlushError(t *testing.T) {
	eth, _, _, pairs := newNEVMNetworkBufferEthereum(t, nil)
	reply := nevmConnectTestReply(t, eth)
	pair := pairs[0]
	start, echo := nevmNetworkStartCommand(1, []byte(pair.Sysblockhash))
	key := []byte("datahash-index-state")
	state, err := eth.chainDb.Get(key)
	if err != nil {
		t.Fatal(err)
	}
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, pair))); got != "connected" {
		t.Fatalf("buffered admission: %q", got)
	}
	if err := eth.chainDb.Delete(key); err != nil {
		t.Fatal(err)
	}
	if got := reply("nevmcomms", []byte(start)); !strings.HasPrefix(got, "flush-failed: ") {
		t.Fatalf("local flush error classified as %q", got)
	}
	if err := eth.chainDb.Put(key, state); err != nil {
		t.Fatal(err)
	}
	if got := reply("nevmcomms", []byte(start)); !strings.HasPrefix(got, "flush-failed: ") {
		t.Fatalf("empty queue acknowledged discarded pair: %q", got)
	}
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, pair))); got != "connected" {
		t.Fatalf("retry admission: %q", got)
	}
	if got := reply("nevmcomms", []byte(start)); got != echo {
		t.Fatalf("repaired flush failed startup: %q", got)
	}
	checkNEVMNetworkBufferCommitted(t, eth, pair)
}

func TestNEVMNetworkActivationDefersFutureBlock(t *testing.T) {
	eth, _, _, pairs := newNEVMNetworkBufferEthereum(t, nil)
	reply := nevmConnectTestReply(t, eth)
	future := *pairs[0]
	header := future.Block.Header()
	header.Time = uint64(time.Now().Add(time.Hour).Unix())
	future.Block = future.Block.WithSeal(header)
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, &future))); got != "connected" {
		t.Fatalf("buffered admission: %q", got)
	}
	start, _ := nevmNetworkStartCommand(1, []byte(future.Sysblockhash))
	if got := reply("nevmcomms", []byte(start)); !strings.HasPrefix(got, "flush-failed: ") ||
		!strings.Contains(got, consensus.ErrFutureBlock.Error()) {
		t.Fatalf("future block at final drain: %q", got)
	}
	if number, _, ok := eth.blockchain.CurrentSyscoinPair(); !ok || number != 0 {
		t.Fatal("future block advanced the executed head")
	}
}

func TestNEVMNetworkActivationChecksGenesisPair(t *testing.T) {
	eth, _, _, _ := newNEVMNetworkBufferEthereum(t, nil)
	reply := nevmConnectTestReply(t, eth)
	bad, _ := nevmNetworkStartCommand(0, common.HexToHash("0x1").Bytes())
	if got := reply("nevmcomms", []byte(bad)); !strings.HasPrefix(got, "flush-failed: ") {
		t.Fatalf("wrong genesis pair: %q", got)
	}
	start, echo := nevmNetworkStartCommand(0, nil)
	if got := reply("nevmcomms", []byte(start)); got != echo {
		t.Fatalf("genesis startup: %q", got)
	}
	if got := reply("nevmcomms", []byte(bad)); !strings.HasPrefix(got, "flush-failed: ") {
		t.Fatalf("duplicate startup skipped pair check: %q", got)
	}
}

func TestNEVMNetworkActivationRequiresPair(t *testing.T) {
	eth, _, _, pairs := newNEVMNetworkBufferEthereum(t, nil)
	reply := nevmConnectTestReply(t, eth)
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, pairs[0]))); got != "connected" {
		t.Fatalf("partial pair admission: %q", got)
	}
	if got := reply("nevmcomms", []byte("\fstartnetwork")); got != "startnetwork-v1-required" {
		t.Fatalf("bare startup reply: %q", got)
	}
	checkNEVMFirstPairBuffered(t, eth, pairs[0])
	eth.bufferLock.Lock()
	defer eth.bufferLock.Unlock()
	if eth.networkStartRequested {
		t.Fatal("bare startup requested peer networking")
	}
}

func TestNEVMNetworkActivationCancelsWithBufferedTail(t *testing.T) {
	eth, stack, done, pairs := newNEVMNetworkBufferEthereum(t, nil)
	reply := nevmConnectTestReply(t, eth)
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, pairs[0]))); got != "connected" {
		t.Fatalf("partial pair admission: %q", got)
	}
	eth.lock.Lock()
	eth.timeLastBlock = time.Now().Add(time.Hour).Unix()
	eth.lock.Unlock()
	start, echo := nevmNetworkStartCommand(1, []byte(pairs[0].Sysblockhash))
	if got := eth.zmqRep.handleNEVMComms(start); got != echo {
		t.Fatalf("startnetwork reply: %q", got)
	}
	checkNEVMNetworkBufferCommitted(t, eth, pairs[0])
	closeNEVMDiscoveryStack(t, stack)
	assertNEVMDiscoveryNotAuthorized(t, eth, done)
}

func TestNEVMNetworkActivationSerializesAdmissionDuringDrain(t *testing.T) {
	eth, _, done, pairs := newNEVMNetworkBufferEthereum(t, nil)
	reply := nevmConnectTestReply(t, eth)
	if got := reply("nevmconnectpair", nevmTestPositionedPayload(1, common.Hash{}, nevmConnectTestPayload(t, pairs[0]))); got != "connected" {
		t.Fatalf("partial pair admission: %q", got)
	}
	// InsertChain updates its atomic head before publishing this event. Leaving
	// the event unconsumed keeps the real activation drain inside InsertChain.
	events := make(chan core.ChainEvent)
	sub := eth.blockchain.SubscribeChainEvent(events)
	defer sub.Unsubscribe()
	start, echo := nevmNetworkStartCommand(1, []byte(pairs[0].Sysblockhash))
	startReply := make(chan string, 1)
	go func() { startReply <- eth.zmqRep.handleNEVMComms(start) }()
	deadline := time.After(8 * time.Second)
	for eth.blockchain.CurrentBlock().Hash() != pairs[0].Block.Hash() {
		select {
		case <-deadline:
			t.Fatal("activation did not begin importing the partial buffer")
		case <-time.After(time.Millisecond):
		}
	}
	started := make(chan struct{})
	admitted := make(chan error, 1)
	go func() {
		close(started)
		admitted <- eth.AddBlock(pairs[1])
	}()
	<-started
	select {
	case got := <-startReply:
		t.Fatalf("startup replied before drain publication: %q", got)
	case err := <-admitted:
		t.Fatalf("concurrent admission escaped an unfinished activation drain: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	select {
	case event := <-events:
		if event.Header.Hash() != pairs[0].Block.Hash() {
			t.Fatal("unexpected activation import event")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("activation import did not reach its publication boundary")
	}
	sub.Unsubscribe()
	select {
	case got := <-startReply:
		if got != echo {
			t.Fatalf("startup reply: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("startup did not acknowledge the completed drain")
	}
	select {
	case err := <-admitted:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent admission did not finish after activation")
	}
	allowNEVMPeerStartup(eth)
	select {
	case ev := <-done:
		if ev.Type != downloader.SyncCompleted || ev.Latest == nil || ev.Latest.Hash() != pairs[1].Block.Hash() {
			t.Fatal("activation omitted the concurrently admitted pair")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("activation did not finish after drain publication")
	}
	waitNEVMDiscoveryWorker(t, eth)
	checkNEVMNetworkBufferCommitted(t, eth, pairs[1])
}
