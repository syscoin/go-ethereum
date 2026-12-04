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
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-zeromq/zmq4"
)

// SYSCOIN: observe the actual daemon exit code after its deferred peer startup.
func TestNEVMPeerStartupExitStatus(t *testing.T) {
	for _, tc := range []struct {
		name string
		exit int
	}{{"occupied_port", 1}, {"orderly_disconnect", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			port := "0"
			if tc.exit != 0 {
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
			if err := core.SendMulti(zmq4.NewMsgFrom([]byte("nevmcomms"), wire)); err != nil {
				t.Fatal(err)
			}
			if tc.exit == 0 {
				reply, err := core.Recv()
				if err != nil || len(reply.Frames) != 2 || string(reply.Frames[1]) != command {
					t.Fatalf("expected startup acknowledgement, got %q, %v", reply.Frames, err)
				}
				if err := core.SendMulti(zmq4.NewMsgFrom([]byte("nevmcomms"), []byte("\ndisconnect"))); err != nil {
					t.Fatal(err)
				}
			}
			geth.ExpectExit()
			exited = true
			if got := geth.ExitStatus(); got != tc.exit {
				t.Fatalf("exit status %d, want %d: %s", got, tc.exit, geth.StderrText())
			}
			if tc.exit != 0 && !strings.Contains(geth.StderrText(), "\nstart NEVM P2P server:") {
				t.Fatalf("missing deferred startup error: %s", geth.StderrText())
			}
		})
	}
}
