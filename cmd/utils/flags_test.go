// Copyright 2019 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

// Package utils contains internal helper functions for go-ethereum commands.
package utils

import (
	"flag"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/eth"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/node"
	"github.com/urfave/cli/v2"
)

func Test_SplitTagsFlag(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args string
		want map[string]string
	}{
		{
			"2 tags case",
			"host=localhost,bzzkey=123",
			map[string]string{
				"host":   "localhost",
				"bzzkey": "123",
			},
		},
		{
			"1 tag case",
			"host=localhost123",
			map[string]string{
				"host": "localhost123",
			},
		},
		{
			"empty case",
			"",
			map[string]string{},
		},
		{
			"garbage",
			"smth=smthelse=123",
			map[string]string{
				"smth": "smthelse=123",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := SplitTagsFlag(tt.args); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("splitTagsFlag() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsNetworkPresetUsesFlagValue(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want bool
	}{
		// SYSCOIN: Explicit false must not select a network preset.
		{name: "syscoin", args: []string{"--syscoin"}, want: true},
		{name: "tanenbaum", args: []string{"--tanenbaum"}, want: true},
		{name: "not tanenbaum", args: []string{"--tanenbaum=false"}, want: false},
		{
			name: "unset",
			want: false,
		},
		{
			name: "enabled",
			args: []string{"--sepolia"},
			want: true,
		},
		{
			name: "explicit false",
			args: []string{"--sepolia=false"},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := newTestContext(t, tt.args, NetworkFlags...)
			if got := IsNetworkPreset(ctx); got != tt.want {
				t.Fatalf("IsNetworkPreset() = %v, want %v", got, tt.want)
			}
		})
	}
}

// Tests that archive nodes index the entire chain by default, while honoring an
// explicitly configured transaction history.
func TestSetTransactionHistory(t *testing.T) {
	t.Parallel()

	var (
		def     = ethconfig.Defaults.TransactionHistory
		uint64p = func(n uint64) *uint64 { return &n }
	)
	tests := []struct {
		name    string
		archive bool
		toml    *uint64 // TransactionHistory from the config file
		legacy  uint64  // TxLookupLimit from the config file
		args    []string
		want    uint64
	}{
		{name: "full node, unset", want: def},
		{name: "full node, flag", args: []string{"--history.transactions=1000"}, want: 1000},
		{name: "full node, config file", toml: uint64p(1000), want: 1000},

		{name: "archive, unset", archive: true, want: 0},
		{name: "archive, flag", archive: true, args: []string{"--history.transactions=250000"}, want: 250000},
		{name: "archive, flag zero", archive: true, args: []string{"--history.transactions=0"}, want: 0},
		{name: "archive, flag default value", archive: true, args: []string{"--history.transactions=2350000"}, want: def},
		{name: "archive, config file", archive: true, toml: uint64p(250000), want: 250000},
		{name: "archive, config file zero", archive: true, toml: uint64p(0), want: 0},
		{name: "archive, flag overrides config file", archive: true, toml: uint64p(250000), args: []string{"--history.transactions=1000"}, want: 1000},
		{name: "archive, legacy config file", archive: true, legacy: 5000, want: 5000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := ethconfig.Defaults
			cfg.NoPruning = tt.archive
			if tt.toml != nil {
				cfg.TransactionHistory = *tt.toml
			}
			if tt.legacy != 0 {
				cfg.TxLookupLimit = tt.legacy
			}
			setTransactionHistory(newTestContext(t, tt.args, TransactionHistoryFlag), &cfg)
			if cfg.TransactionHistory != tt.want {
				t.Fatalf("TransactionHistory = %d, want %d", cfg.TransactionHistory, tt.want)
			}
		})
	}
}

func newTestContext(t *testing.T, args []string, flags ...cli.Flag) *cli.Context {
	t.Helper()

	set := flag.NewFlagSet("test", flag.ContinueOnError)
	for _, f := range flags {
		if err := f.Apply(set); err != nil {
			t.Fatal(err)
		}
	}
	if err := set.Parse(args); err != nil {
		t.Fatal(err)
	}
	return cli.NewContext(nil, set, nil)
}

// SYSCOIN: Core requests real templates separately from pending RPC previews.
func TestSyscoinMinerFeeRecipientFlags(t *testing.T) {
	producer, preview := common.HexToAddress("0x1234"), common.HexToAddress("0xabcd")
	var zero common.Address
	for _, tc := range []struct {
		name              string
		args              []string
		template, pending common.Address
	}{
		{"defaults", nil, zero, zero},
		{"etherbase", []string{"--miner.etherbase", producer.Hex()}, producer, zero},
		{"pending", []string{"--miner.pending.feeRecipient", preview.Hex()}, zero, preview},
		{"forwarded", []string{"--miner.pendingfeerecipient=" + preview.Hex()}, zero, preview},
		{"pending-first", []string{"--miner.pending.feeRecipient", preview.Hex(), "--miner.etherbase=" + producer.Hex()}, producer, preview},
		{"etherbase-first", []string{"--miner.etherbase", producer.Hex(), "--miner.pendingfeerecipient", preview.Hex()}, producer, preview},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ethconfig.Defaults
			app := cli.NewApp()
			app.Flags = []cli.Flag{MinerEtherbaseFlag, MinerPendingFeeRecipientFlag}
			app.Action = func(ctx *cli.Context) error {
				setEtherbase(ctx, &cfg)
				return nil
			}
			if err := app.Run(append([]string{"geth"}, tc.args...)); err != nil {
				t.Fatal(err)
			}
			stack, err := node.New(&node.Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer stack.Close()
			cfg.Genesis, cfg.SyncMode = core.DefaultSyscoinGenesisBlock(), ethconfig.FullSync
			cfg.TxPool.NoLocals, cfg.LogNoHistory = true, true
			cfg.TxPool.Journal, cfg.BlobPool.Datadir = "", ""
			cfg.NEVMPubEP = "inproc://" + tc.name
			backend, err := eth.New(stack, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := stack.Start(); err != nil {
				t.Fatal(err)
			}
			block := backend.CreateBlock()
			if block == nil {
				t.Fatal("no NEVM block template")
			}
			if block.Coinbase() != tc.template {
				t.Errorf("template coinbase = %s, want %s", block.Coinbase(), tc.template)
			}
			pending, _, _ := backend.Miner().Pending()
			if pending == nil {
				t.Fatal("no pending block")
			}
			if pending.Coinbase() != tc.pending {
				t.Errorf("pending coinbase = %s, want %s", pending.Coinbase(), tc.pending)
			}
		})
	}
}
