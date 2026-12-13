// Copyright 2014 The go-ethereum Authors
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

// Package core implements the Ethereum consensus protocol.
package eth

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings" // SYSCOIN: exact recovery durability command.
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/node"
	"github.com/go-zeromq/zmq4"
)

func encodeSyscoinDisplayHash(serializedHash []byte) string {
	// SYSCOIN: The pairing DB stores uint256's 32 serialized little-endian
	// bytes. Status uses the conventional display order consumed by SetHex.
	display := make([]byte, 32)
	if len(serializedHash) == len(display) {
		for i := range serializedHash {
			display[len(display)-1-i] = serializedHash[i]
		}
	}
	return hex.EncodeToString(display)
}

func (zmq *ZMQRep) currentNEVMBlockInfo() (uint64, string, bool) {
	count, sysHash, ok := zmq.eth.blockchain.CurrentSyscoinPair()
	return count, encodeSyscoinDisplayHash(sysHash), ok
}

// SYSCOIN: Core owns a managed endpoint only if its fresh challenge exists
// inside this running node's instance directory. Never accept a caller's path.
func (zmq *ZMQRep) managedNEVMCommand(command string) (reply, stopMarker string) {
	const denied = "managed-owner-unverified"
	if len(command) < 2 || int(command[0]) != len(command)-1 {
		return denied, ""
	}
	text := command[1:]
	verb, nonce, ok := strings.Cut(text, ":")
	if !ok || (verb != "managed-status-v1" && verb != "managed-stop-v1") || len(nonce) != 64 {
		return denied, ""
	}
	for _, ch := range nonce {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return denied, ""
		}
	}
	if zmq.eth == nil || zmq.eth.stack == nil {
		return denied, ""
	}
	dir := zmq.eth.stack.InstanceDir()
	if dir == "" {
		return denied, ""
	}
	path := filepath.Join(dir, ".syscoin-nevm-owner-"+nonce)
	marker, err := os.Lstat(path)
	if err != nil || !marker.Mode().IsRegular() || marker.Size() != 0 {
		return denied, ""
	}
	if verb == "managed-stop-v1" {
		return text, path
	}
	return text, ""
}

// handleNEVMComms receives Core's serialized string, including its length byte.
// The generic ack is not proof of a flush. Core must require flushed and then
// query blockinfo to verify the exact committed pair before completing replay.
func (zmq *ZMQRep) handleNEVMComms(command string) string {
	// SYSCOIN: an exact echo binds the final IBD buffer drain to Core's tip.
	if len(command) > 1 && strings.HasPrefix(command[1:], nevmStartNetworkPrefix) {
		text, number, hash, err := parseNEVMPairCommand(command, nevmStartNetworkPrefix)
		if err == nil {
			err = zmq.eth.startNEVMNetwork(number, common.BytesToHash(hash))
		}
		if err != nil {
			log.Error("NEVM network startup deferred", "err", err)
			return nevmFlushResult(err)
		}
		return text
	}
	// SYSCOIN: generic legacy ack is never proof of this storage barrier.
	if len(command) > 1 && strings.HasPrefix(command[1:], nevmDurablePairPrefix) {
		text, number, hash, err := parseNEVMPairCommand(command, nevmDurablePairPrefix)
		if err == nil {
			err = zmq.eth.syncNEVMPair(number, hash)
		}
		if err != nil {
			log.Error("NEVM durability fence failed", "err", err)
			return "durable-pair-error"
		}
		return text
	}
	// SYSCOIN: acknowledge only the checked, already-executed Core finality pair.
	if len(command) > 1 && strings.HasPrefix(command[1:], nevmFinalityPrefix) {
		text, number, hash, err := parseNEVMPairCommand(command, nevmFinalityPrefix)
		if err == nil {
			err = zmq.eth.blockchain.SetSyscoinFinality(number, hash)
		}
		if err != nil {
			log.Debug("NEVM finality update deferred", "err", err)
			return "finality-error"
		}
		return text
	}
	switch command {
	case "\x0fconnect-pair-v1":
		return "connect-pair-v1"
	case "\x0aconnect-v1":
		return "connect-v1"
	case "\x0apayload-v1":
		return "payload-v1"
	case "\x05flush":
		err := zmq.eth.flushBufferedBlocks()
		if err != nil {
			log.Error("NEVM buffer flush failed", "err", err)
		}
		return nevmFlushResult(err)
	case "\fstartnetwork":
		// SYSCOIN: An unqualified startup must not receive the generic ack.
		return "startnetwork-v1-required"
	}
	return "ack"
}

type ZMQRep struct {
	NEVMPubEP string
	eth       *Ethereum
	rep       zmq4.Socket
	ctx       context.Context
	cancel    context.CancelFunc
	// SYSCOIN: serialize listener startup/closure and join its dispatcher.
	mu     sync.Mutex
	done   chan struct{}
	closed bool
}

func (zmq *ZMQRep) Close() {
	zmq.mu.Lock()
	if !zmq.closed {
		zmq.closed = true
		zmq.cancel()
		if err := zmq.rep.Close(); err != nil {
			log.Error("ZMQ socket close error", "err", err)
		} else {
			log.Info("ZMQ socket closed successfully")
		}
	}
	done := zmq.done
	zmq.mu.Unlock()
	// An active command may need backend locks while finishing after cancellation.
	if done != nil {
		<-done
	}
}

func (zmq *ZMQRep) InitZMQListener() error {
	zmq.mu.Lock()
	defer zmq.mu.Unlock()
	if err := zmq.ctx.Err(); err != nil {
		return err
	}
	if zmq.done != nil {
		return nil
	}
	err := zmq.rep.Listen(zmq.NEVMPubEP)
	if err != nil {
		log.Error("could not listen on NEVM REP point", "endpoint", zmq.NEVMPubEP, "err", err)
		return err
	}
	zmq.done = make(chan struct{})
	go func(zmq *ZMQRep) {
		defer close(zmq.done)
		for {
			select {
			case <-zmq.ctx.Done():
				log.Info("ZMQ listener stopped due to context cancellation")
				return
			default:
				msg, err := zmq.rep.Recv()
				if err != nil {
					if zmq.ctx.Err() != nil {
						log.Info("ZMQ context cancelled, exiting loop")
						return
					}
					log.Error("ZMQ receive error", "err", err)
					continue
				}
				// Cancellation may race a queued receive; do not dispatch it afterward.
				if zmq.ctx.Err() != nil {
					return
				}
				if len(msg.Frames) != 2 {
					log.Error("Invalid number of message frames", "len", len(msg.Frames))
					msgSend := zmq4.NewMsgFrom([]byte("error"), []byte("invalid-message-frames"))
					if err := zmq.rep.SendMulti(msgSend); err != nil {
						log.Error("ZMQ send error", "topic", "error", "err", err)
					}
					continue
				}
				strTopic := string(msg.Frames[0])
				if strTopic == "nevmcomms" {
					command := string(msg.Frames[1])
					if command == "\ndisconnect" {
						log.Info("ZMQ: exiting...")
						go zmq.eth.Shutdown()
						return
					}
					var result, stopMarker string
					if len(command) > 1 && strings.HasPrefix(command[1:], "managed-") {
						result, stopMarker = zmq.managedNEVMCommand(command)
					} else {
						result = zmq.handleNEVMComms(command)
					}
					msgSend := zmq4.NewMsgFrom([]byte("nevmcomms"), []byte(result))
					if err := zmq.rep.SendMulti(msgSend); err != nil {
						log.Error("ZMQ send error", "topic", strTopic, "err", err)
					}
					if stopMarker != "" {
						// SendMulti queues the reply. Core removes its marker after receiving
						// it or timing out. Bound the wait in case Core exits first.
						for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && zmq.ctx.Err() == nil; {
							if _, err := os.Lstat(stopMarker); err != nil {
								break
							}
							time.Sleep(10 * time.Millisecond)
						}
						zmq.eth.Shutdown()
						return
					}
				} else if strTopic == "nevmconnect" || strTopic == "nevmconnectpair" {
					var result string
					if strTopic == "nevmconnectpair" {
						result = zmq.handleNEVMConnectPair(msg.Frames[1])
					} else {
						result = zmq.handleNEVMConnect(msg.Frames[1])
					}
					msgSend := zmq4.NewMsgFrom([]byte(strTopic), []byte(result))
					if err := zmq.rep.SendMulti(msgSend); err != nil {
						log.Error("ZMQ send error", "topic", strTopic, "err", err)
					}
				} else if strTopic == "nevmvalidate" {
					result := zmq.handleNEVMValidate(msg.Frames[1])
					msgSend := zmq4.NewMsgFrom([]byte("nevmvalidate"), []byte(result))
					if err := zmq.rep.SendMulti(msgSend); err != nil {
						log.Error("ZMQ send error", "topic", strTopic, "err", err)
					}
				} else if strTopic == "nevmdisconnect" {
					result := "disconnected"
					var nevmBlockDisconnect types.NEVMBlockDisconnect
					err = nevmBlockDisconnect.Deserialize(msg.Frames[1])
					if err != nil {
						log.Error("deleteBlockSub Deserialize", "err", err)
						result = err.Error()
					} else {
						err = zmq.eth.DeleteBlock(&nevmBlockDisconnect)
						if err != nil {
							log.Error("deleteBlockSub DeleteBlock", "err", err)
							result = err.Error()
						}
					}
					msgSend := zmq4.NewMsgFrom([]byte("nevmdisconnect"), []byte(result))
					if err := zmq.rep.SendMulti(msgSend); err != nil {
						log.Error("ZMQ send error", "topic", strTopic, "err", err)
					}
				} else if strTopic == "nevmblock" {
					msgSend := zmq.handleNEVMBlock()
					if err := zmq.rep.SendMulti(msgSend); err != nil {
						log.Error("ZMQ send error", "topic", strTopic, "err", err)
					}
				} else if strTopic == "nevmblockinfo" {
					current, lastSysHash, ok := zmq.currentNEVMBlockInfo()
					count := strconv.FormatUint(current, 10)
					if !ok {
						// A non-numeric count makes the Core side fail closed instead
						// of accepting a torn or unpaired status snapshot.
						count = "unavailable"
					}
					// SYSCOIN: Count alone cannot distinguish equal-height Syscoin
					// forks after a crash. Return the exact paired branch tip atomically.
					msgSend := zmq4.NewMsgFrom([]byte("nevmblockinfo"), []byte(count), []byte(lastSysHash))
					if err := zmq.rep.SendMulti(msgSend); err != nil {
						log.Error("ZMQ send error", "topic", strTopic, "err", err)
					}
				} else {
					log.Error("Unknown ZMQ request topic", "topic", strTopic)
					msgSend := zmq4.NewMsgFrom([]byte(strTopic), []byte("unknown-topic"))
					if err := zmq.rep.SendMulti(msgSend); err != nil {
						log.Error("ZMQ send error", "topic", strTopic, "err", err)
					}
				}
			}
		}
	}(zmq)
	return nil
}

func NewZMQRep(stackIn *node.Node, ethIn *Ethereum, NEVMPubEPIn string) *ZMQRep {
	ctx, cancel := context.WithCancel(context.Background())
	zmq := &ZMQRep{
		NEVMPubEP: NEVMPubEPIn,
		eth:       ethIn,
		rep:       zmq4.NewRep(ctx),
		ctx:       ctx,
		cancel:    cancel,
	}
	log.Info("zmq Init")
	return zmq
}
