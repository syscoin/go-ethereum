// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.

// SYSCOIN: NEVM compatibility and lifecycle controls.
package eth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-zeromq/zmq4"
)

func managedRequest(t *testing.T, client zmq4.Socket, text, want string) {
	t.Helper()
	nevmFinalityRequest(t, client, append([]byte{byte(len(text))}, text...), want)
}

func TestNEVMManagedOwnerBindsStatusAndStopToInstanceDir(t *testing.T) {
	owner, stack, _, _ := newNEVMFinalityEthereum(t, t.TempDir(), true)
	peer, peerStack, _, _ := newNEVMFinalityEthereum(t, t.TempDir(), true)
	ownerClient, peerClient := nevmListenerClient(t, owner.zmqRep), nevmListenerClient(t, peer.zmqRep)

	const status, stop, denied = "managed-status-v1:", "managed-stop-v1:", "managed-owner-unverified"
	nonce, peerNonce := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	marker := filepath.Join(stack.InstanceDir(), ".syscoin-nevm-owner-"+nonce)
	peerMarker := filepath.Join(peerStack.InstanceDir(), ".syscoin-nevm-owner-"+peerNonce)
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(peerMarker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	managedRequest(t, ownerClient, status+nonce, status+nonce)
	managedRequest(t, peerClient, status+nonce, denied)
	managedRequest(t, peerClient, stop+nonce, denied)
	managedRequest(t, ownerClient, stop+peerNonce, denied)

	// The status check does not authorize a later stop. Check the file again.
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	managedRequest(t, ownerClient, stop+nonce, denied)
	if err := os.Symlink(peerMarker, marker); err != nil {
		t.Fatal(err)
	}
	managedRequest(t, ownerClient, stop+nonce, denied)
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("not an empty challenge"), 0600); err != nil {
		t.Fatal(err)
	}
	managedRequest(t, ownerClient, stop+nonce, denied)
	if err := os.Truncate(marker, 0); err != nil {
		t.Fatal(err)
	}
	nevmFinalityRequest(t, ownerClient, append([]byte{0}, stop+nonce...), denied)
	for _, malformed := range []string{nonce[:63], strings.ToUpper(nonce), strings.Repeat("/", 64)} {
		managedRequest(t, ownerClient, stop+malformed, denied)
	}
	managedRequest(t, ownerClient, stop+nonce, stop+nonce)
	select {
	case <-owner.zmqRep.done:
		t.Fatal("managed listener exited before Core released the stop marker")
	default:
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { stack.Wait(); close(done) }()
	waitNEVMListenerSignal(t, done, "managed stop did not close the owning node")
	managedRequest(t, peerClient, status+peerNonce, status+peerNonce)
}

func TestNEVMManagedOwnerRejectsEphemeralNode(t *testing.T) {
	t.Chdir(t.TempDir())
	owner, _, _, _ := newNEVMFinalityEthereum(t, "", true)
	client := nevmListenerClient(t, owner.zmqRep)
	nonce := strings.Repeat("ef", 32)
	if err := os.WriteFile(".syscoin-nevm-owner-"+nonce, nil, 0600); err != nil {
		t.Fatal(err)
	}
	managedRequest(t, client, "managed-stop-v1:"+nonce, "managed-owner-unverified")
}
