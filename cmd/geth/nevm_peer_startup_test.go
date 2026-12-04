// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/big"
	"net"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/go-zeromq/zmq4"
	"github.com/syscoin/syscoinwire/syscoin/wire"
)

// SYSCOIN: observe the actual daemon exit code after deferred startup or shutdown.
func TestNEVMPeerStartupExitStatus(t *testing.T) {
	for _, tc := range []struct {
		name     string
		exit     int
		cliError string
		buffer   bool
	}{
		{"occupied_port", 1, "start NEVM P2P server:", false},
		{"orderly_disconnect", 0, "", false},
		{"failed_final_flush", 1, "flush buffered NEVM blocks on shutdown: block in the future", true},
		{"interrupted_final_flush", 1, "flush buffered NEVM blocks on shutdown: block in the future", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "interrupted_final_flush" && runtime.GOOS == "windows" {
				t.Skip("os.Process.Signal does not support os.Interrupt on Windows")
			}
			port := "0"
			if tc.name == "occupied_port" {
				// Match the daemon's wildcard bind on both IP families.
				occupied, err := net.Listen("tcp", ":0")
				if err != nil {
					t.Fatal(err)
				}
				defer occupied.Close()
				port = strconv.Itoa(occupied.Addr().(*net.TCPAddr).Port)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			endpoint := "tcp://" + listener.Addr().String()
			listener.Close()
			geth := runGeth(t, "--tanenbaum", "--syscoin.statebootstrap.disable", "--nevmpub", endpoint,
				"--port", port, "--nodiscover", "--nat", "none", "--ipcdisable", "--authrpc.port", "0",
				"--cache", "32", "--syncmode", "full")
			exited := false
			defer func() {
				if !exited {
					geth.Kill()
					geth.WaitExit()
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			core := zmq4.NewReq(ctx, zmq4.WithTimeout(10*time.Second), zmq4.WithDialerRetry(100*time.Millisecond), zmq4.WithDialerMaxRetries(-1))
			defer core.Close()
			if err := core.Dial(endpoint); err != nil {
				t.Fatal(err)
			}
			command := "startnetwork-v1:0:" + strings.Repeat("0", 64)
			wire := append([]byte{byte(len(command))}, command...)
			request := zmq4.NewMsgFrom([]byte("nevmcomms"), wire)
			expectedReply := command
			if tc.buffer {
				// While IBD is buffering, the sender's clock can be ahead of
				// Geth's. The final import then reports ErrFutureBlock.
				request = zmq4.NewMsgFrom([]byte("nevmconnectpair"), futureNEVMBlockPair(t))
				expectedReply = "connected"
			}
			if err := core.SendMulti(request); err != nil {
				t.Fatal(err)
			}
			if tc.name != "occupied_port" {
				reply, err := core.Recv()
				if err != nil || len(reply.Frames) != 2 || string(reply.Frames[1]) != expectedReply {
					t.Fatalf("expected %q, got %q, %v", expectedReply, reply.Frames, err)
				}
				if tc.name == "interrupted_final_flush" {
					geth.Interrupt()
					if geth.Err != nil {
						t.Fatal(geth.Err)
					}
				} else if err := core.SendMulti(zmq4.NewMsgFrom([]byte("nevmcomms"), []byte("\ndisconnect"))); err != nil {
					t.Fatal(err)
				}
			}
			geth.ExpectExit()
			exited = true
			if got := geth.ExitStatus(); got != tc.exit {
				t.Fatalf("exit status %d, want %d: %s", got, tc.exit, geth.StderrText())
			}
			if tc.cliError != "" && !strings.Contains(geth.StderrText(), "\n"+tc.cliError) {
				t.Fatalf("missing CLI error %q: %s", tc.cliError, geth.StderrText())
			}
		})
	}
}

// SYSCOIN: generate an ordinary first block with a sender clock ahead of the test daemon.
func futureNEVMBlockPair(t *testing.T) []byte {
	t.Helper()
	genesis := core.DefaultTanenbaumGenesisBlock()
	engine := beacon.New(ethash.NewFaker())
	defer engine.Close()
	db, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 1, func(_ int, gen *core.BlockGen) {
		gen.OffsetTime(time.Now().Add(time.Hour).Unix() - int64(gen.Timestamp()))
		gen.SetDifficulty(big.NewInt(1))
	})
	defer db.Close()
	block := blocks[0]
	data, err := rlp.EncodeToBytes(block)
	if err != nil {
		t.Fatal(err)
	}
	pair := wire.NEVMBlockWire{
		NEVMBlockHash: block.Hash().Bytes(), TxRoot: block.TxHash().Bytes(), ReceiptRoot: block.ReceiptHash().Bytes(),
		NEVMBlockData: data, SYSBlockHash: common.HexToHash("0x01").Bytes(), BTCPrevHash: common.Hash{}.Bytes(),
	}
	encoded := bytes.NewBuffer(binary.LittleEndian.AppendUint64(nil, block.NumberU64()))
	encoded.Write(common.Hash{}.Bytes())
	if err := pair.Serialize(encoded); err != nil {
		t.Fatal(err)
	}
	return encoded.Bytes()
}
