// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/podaproof"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/urfave/cli/v2"
)

var podaProofCommand = &cli.Command{
	Name:  "poda-proof",
	Usage: "Pack or check a zkSYS GKR proof carried as a Blake2s PoDA blob",
	Subcommands: []*cli.Command{
		{Name: "pack", Usage: "Read raw wrap calldata from stdin and write a binary PoDA envelope to stdout", Action: packPodaProof},
		verifyPodaCommand(false),
		verifyPodaCommand(true),
		{Name: "stage", Usage: "Authenticate one PoDA content item from stdin and atomically retain it for private replay", Flags: []cli.Flag{&cli.StringFlag{Name: "archive", Required: true}, &cli.StringFlag{Name: "version-hash", Required: true}}, Action: stagePrivateProof},
		{Name: "reference", Usage: "Write signed-call calldata for a previous typed Core publication", Flags: []cli.Flag{&cli.StringFlag{Name: "publication", Required: true}, &cli.StringFlag{Name: "version-hash", Required: true}, &cli.StringFlag{Name: "batch", Required: true}, &cli.Uint64Flag{Name: "height", Required: true}}, Action: encodePrivateReference},
	},
}

func verifyPodaCommand(published bool) *cli.Command {
	cmd := &cli.Command{Name: "verify", Usage: "Verify the envelope on stdin against a release profile and canonical NEVM block", Action: checkPodaProof, Flags: []cli.Flag{
		&cli.StringFlag{Name: "rpc", Required: true, Usage: "Trusted NEVM endpoint or IPC file"},
		&cli.StringFlag{Name: "profile", Required: true, Usage: "Independently trusted JSON containing chainId, wrap, wrapCodeHash and recursion"},
		&cli.StringFlag{Name: "block", Required: true, Usage: "Canonical NEVM block hash with the deployed verifier"},
		&cli.StringFlag{Name: "batch", Required: true, Usage: "Full 32-byte statement from settlement inputs"},
		&cli.StringFlag{Name: "version-hash", Required: true, Usage: "Full Core version hash (0x01 and 32-byte Blake2s digest)"},
	}}
	if published {
		cmd.Name = "verify-published"
		cmd.Usage = "Verify a Core block publication and its proof against canonical paired NEVM state"
		cmd.Flags = append(cmd.Flags, &cli.StringFlag{Name: "publication", Required: true, Usage: "Block-qualified syscoingetspvproof JSON from Core"})
	}
	return cmd
}

func readPodaInput(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, podaproof.MaxSize+1))
	if err == nil && len(data) > podaproof.MaxSize {
		err = errors.New("input exceeds maximum PoDA blob size")
	}
	return data, err
}

func packPodaProof(ctx *cli.Context) error {
	wire, err := readPodaInput(ctx.App.Reader)
	if err != nil {
		return err
	}
	blob, err := podaproof.Pack(wire)
	if err != nil {
		return err
	}
	if _, err := ctx.App.Writer.Write(blob); err != nil {
		return err
	}
	key := podaproof.VersionHash(blob)
	_, err = fmt.Fprintln(ctx.App.ErrWriter, hexutil.Encode(key[:]))
	return err
}

type podaVerifierProfile struct {
	ChainID      *hexutil.Big   `json:"chainId"`
	Wrap         common.Address `json:"wrap"`
	WrapCodeHash common.Hash    `json:"wrapCodeHash"`
	Recursion    common.Hash    `json:"recursion"`
}

func checkPodaProof(ctx *cli.Context) error {
	f, err := os.Open(ctx.String("profile"))
	if err != nil {
		return err
	}
	defer f.Close()
	var profile podaVerifierProfile
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&profile); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing release profile data")
	}
	if profile.ChainID == nil || (*big.Int)(profile.ChainID).Sign() <= 0 ||
		profile.Wrap == (common.Address{}) || profile.WrapCodeHash == (common.Hash{}) || profile.Recursion == (common.Hash{}) {
		return errors.New("incomplete verifier release profile")
	}
	var block, batch common.Hash
	if err := block.UnmarshalText([]byte(ctx.String("block"))); err != nil {
		return fmt.Errorf("block: %w", err)
	}
	if err := batch.UnmarshalText([]byte(ctx.String("batch"))); err != nil {
		return fmt.Errorf("batch: %w", err)
	}
	key, err := hexutil.Decode(ctx.String("version-hash"))
	if err != nil {
		return err
	}
	blob, err := readPodaInput(ctx.App.Reader)
	if err != nil {
		return err
	}
	wire, err := podaproof.Open(blob, key)
	if err != nil {
		return err
	}

	callCtx, cancel := context.WithTimeout(ctx.Context, 30*time.Second)
	defer cancel()
	client, err := rpc.DialContext(callCtx, ctx.String("rpc"))
	if err != nil {
		return err
	}
	defer client.Close()
	result := map[string]any{"block": block, "batch": batch, "recursion": profile.Recursion, "versionHash": hexutil.Encode(key), "wireBytes": len(wire)}
	if ctx.Command.Name == "verify-published" {
		published, err := verifyPublicationFile(callCtx, client, ctx.String("publication"), block, key)
		if err != nil {
			return err
		}
		result["coreBlock"] = published.CoreHash.String()
		result["publicationTx"] = published.TxID.String()
		result["publicationNEVMBlock"] = published.NEVMHash
	}
	if err := verifyPodaWire(callCtx, client, profile, block, batch, wire); err != nil {
		return err
	}
	return json.NewEncoder(ctx.App.Writer).Encode(result)
}

func verifyPodaWire(ctx context.Context, client *rpc.Client, profile podaVerifierProfile, block, batch common.Hash, wire []byte) error {
	var chainID hexutil.Big
	if err := client.CallContext(ctx, &chainID, "eth_chainId"); err != nil {
		return err
	}
	if (*big.Int)(&chainID).Cmp((*big.Int)(profile.ChainID)) != 0 {
		return errors.New("NEVM chain ID mismatch")
	}

	// Both operations must see the same canonical block, including across reorgs.
	at := rpc.BlockNumberOrHashWithHash(block, true)
	var code hexutil.Bytes
	if err := client.CallContext(ctx, &code, "eth_getCode", profile.Wrap, at); err != nil {
		return err
	}
	if len(code) == 0 || crypto.Keccak256Hash(code) != profile.WrapCodeHash {
		return errors.New("wrap runtime hash mismatch")
	}

	// The genuine verifier makes a stateful callback. eth_call simulates that
	// callback and discards its effects, so this check never records a receipt.
	var mark hexutil.Bytes
	call := map[string]any{"to": profile.Wrap, "input": hexutil.Bytes(wire)}
	if err := client.CallContext(ctx, &mark, "eth_call", call, at); err != nil {
		return fmt.Errorf("wrap verification: %w", err)
	}
	if len(mark) != 64 || !bytes.Equal(mark[:32], batch[:]) || !bytes.Equal(mark[32:], profile.Recursion[:]) {
		return errors.New("authenticated statement or recursion mismatch")
	}
	return nil
}

func privateProofKey(ctx *cli.Context) ([33]byte, error) {
	var key [33]byte
	if err := hexutil.UnmarshalFixedText("version-hash", []byte(ctx.String("version-hash")), key[:]); err != nil {
		return key, err
	}
	if key[0] != 1 {
		return key, errors.New("expected typed Blake2s PoDA key")
	}
	return key, nil
}
func stagePrivateProof(ctx *cli.Context) error {
	key, err := privateProofKey(ctx)
	if err != nil {
		return err
	}
	blob, err := readPodaInput(ctx.App.Reader)
	if err != nil {
		return err
	}
	return podaproof.Archive(ctx.String("archive")).Store(blob, key)
}
func encodePrivateReference(ctx *cli.Context) error {
	key, err := privateProofKey(ctx)
	if err != nil {
		return err
	}
	var batch common.Hash
	if err = batch.UnmarshalText([]byte(ctx.String("batch"))); err != nil {
		return err
	}
	height := ctx.Uint64("height")
	if height == 0 {
		return errors.New("publication height is zero")
	}
	p, err := readPublication(ctx.String("publication"))
	if err != nil {
		return err
	}
	data, err := p.Calldata(height, key, batch)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(ctx.App.Writer, hexutil.Encode(data))
	return err
}
