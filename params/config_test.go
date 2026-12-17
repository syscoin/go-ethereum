// Copyright 2017 The go-ethereum Authors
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

package params

import (
	"math"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
)

func TestCheckConfigForkOrderVaultMigration(t *testing.T) {
	validV2 := common.HexToAddress("0x2222222222222222222222222222222222222222")
	cfg := func(v2 common.Address) *ChainConfig {
		return &ChainConfig{
			NexusBlock:          big.NewInt(1),
			VaultMigrationBlock: big.NewInt(2),
			VaultManagerV2:      v2,
		}
	}
	if err := cfg(validV2).CheckConfigForkOrder(); err != nil {
		t.Fatalf("valid vaultManagerV2 rejected: %v", err)
	}
	if err := cfg(VaultManager).CheckConfigForkOrder(); err == nil {
		t.Fatal("expected reject when vaultManagerV2 equals VaultManager")
	} else if !strings.Contains(err.Error(), "equals current VaultManager") {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := cfg(VaultManagerV2).CheckConfigForkOrder(); err == nil {
		t.Fatal("expected reject stub vaultManagerV2")
	}
}

func TestTanenbaumVaultMigrationConfig(t *testing.T) {
	const expectedMigrationBlock int64 = 947000
	expectedVault := common.HexToAddress("0x28bD37C0926575f2568ea8f297c0745EF16174Ab")

	if TanenbaumChainConfig.VaultMigrationBlock == nil ||
		TanenbaumChainConfig.VaultMigrationBlock.Cmp(big.NewInt(expectedMigrationBlock)) != 0 {
		t.Fatalf("VaultMigrationBlock=%v want %d",
			TanenbaumChainConfig.VaultMigrationBlock, expectedMigrationBlock)
	}
	if TanenbaumChainConfig.VaultManagerV2 != expectedVault {
		t.Fatalf("VaultManagerV2=%s want %s",
			TanenbaumChainConfig.VaultManagerV2, expectedVault)
	}
	if err := TanenbaumChainConfig.CheckConfigForkOrder(); err != nil {
		t.Fatalf("Tanenbaum bridge V2 config rejected: %v", err)
	}
}

func TestMainnetVaultMigrationConfig(t *testing.T) {
	const expectedMigrationBlock int64 = 975316
	expectedVault := common.HexToAddress("0x28bD37C0926575f2568ea8f297c0745EF16174Ab")

	if SyscoinChainConfig.LibertyBlock == nil ||
		SyscoinChainConfig.LibertyBlock.Cmp(big.NewInt(expectedMigrationBlock)) != 0 {
		t.Fatalf("LibertyBlock=%v want %d",
			SyscoinChainConfig.LibertyBlock, expectedMigrationBlock)
	}
	if SyscoinChainConfig.VaultMigrationBlock == nil ||
		SyscoinChainConfig.VaultMigrationBlock.Cmp(big.NewInt(expectedMigrationBlock)) != 0 {
		t.Fatalf("VaultMigrationBlock=%v want %d",
			SyscoinChainConfig.VaultMigrationBlock, expectedMigrationBlock)
	}
	if SyscoinChainConfig.VaultManagerV2 != expectedVault {
		t.Fatalf("VaultManagerV2=%s want %s",
			SyscoinChainConfig.VaultManagerV2, expectedVault)
	}
	if err := SyscoinChainConfig.CheckConfigForkOrder(); err != nil {
		t.Fatalf("mainnet bridge V2 config rejected: %v", err)
	}
}

func TestCheckCompatible(t *testing.T) {
	type test struct {
		stored, new   *ChainConfig
		headBlock     uint64
		headTimestamp uint64
		wantErr       *ConfigCompatError
	}
	tests := []test{
		{stored: AllEthashProtocolChanges, new: AllEthashProtocolChanges, headBlock: 0, headTimestamp: 0, wantErr: nil},
		{stored: AllEthashProtocolChanges, new: AllEthashProtocolChanges, headBlock: 0, headTimestamp: uint64(time.Now().Unix()), wantErr: nil},
		{stored: AllEthashProtocolChanges, new: AllEthashProtocolChanges, headBlock: 100, wantErr: nil},
		{
			stored:    &ChainConfig{EIP150Block: big.NewInt(10)},
			new:       &ChainConfig{EIP150Block: big.NewInt(20)},
			headBlock: 9,
			wantErr:   nil,
		},
		{
			stored:    AllEthashProtocolChanges,
			new:       &ChainConfig{HomesteadBlock: nil},
			headBlock: 3,
			wantErr: &ConfigCompatError{
				What:          "Homestead fork block",
				StoredBlock:   big.NewInt(0),
				NewBlock:      nil,
				RewindToBlock: 0,
			},
		},
		{
			stored:    AllEthashProtocolChanges,
			new:       &ChainConfig{HomesteadBlock: big.NewInt(1)},
			headBlock: 3,
			wantErr: &ConfigCompatError{
				What:          "Homestead fork block",
				StoredBlock:   big.NewInt(0),
				NewBlock:      big.NewInt(1),
				RewindToBlock: 0,
			},
		},
		{
			stored:    &ChainConfig{HomesteadBlock: big.NewInt(30), EIP150Block: big.NewInt(10)},
			new:       &ChainConfig{HomesteadBlock: big.NewInt(25), EIP150Block: big.NewInt(20)},
			headBlock: 25,
			wantErr: &ConfigCompatError{
				What:          "EIP150 fork block",
				StoredBlock:   big.NewInt(10),
				NewBlock:      big.NewInt(20),
				RewindToBlock: 9,
			},
		},
		{
			stored:    &ChainConfig{ConstantinopleBlock: big.NewInt(30)},
			new:       &ChainConfig{ConstantinopleBlock: big.NewInt(30), PetersburgBlock: big.NewInt(30)},
			headBlock: 40,
			wantErr:   nil,
		},
		{
			stored:    &ChainConfig{ConstantinopleBlock: big.NewInt(30)},
			new:       &ChainConfig{ConstantinopleBlock: big.NewInt(30), PetersburgBlock: big.NewInt(31)},
			headBlock: 40,
			wantErr: &ConfigCompatError{
				What:          "Petersburg fork block",
				StoredBlock:   nil,
				NewBlock:      big.NewInt(31),
				RewindToBlock: 30,
			},
		},
		{
			stored:        &ChainConfig{ShanghaiTime: newUint64(10)},
			new:           &ChainConfig{ShanghaiTime: newUint64(20)},
			headTimestamp: 9,
			wantErr:       nil,
		},
		{
			stored:        &ChainConfig{ShanghaiTime: newUint64(10)},
			new:           &ChainConfig{ShanghaiTime: newUint64(20)},
			headTimestamp: 25,
			wantErr: &ConfigCompatError{
				What:         "Shanghai fork timestamp",
				StoredTime:   newUint64(10),
				NewTime:      newUint64(20),
				RewindToTime: 9,
			},
		},
		{
			// Configs persisted before eip170Block existed activate EIP-170
			// with EIP-158, so scheduling it explicitly at the same block is
			// not a change.
			stored:    &ChainConfig{EIP158Block: big.NewInt(10)},
			new:       &ChainConfig{EIP158Block: big.NewInt(10), EIP170Block: big.NewInt(10)},
			headBlock: 100,
			wantErr:   nil,
		},
		{
			stored:    &ChainConfig{EIP158Block: big.NewInt(10)},
			new:       &ChainConfig{EIP158Block: big.NewInt(10), EIP170Block: big.NewInt(20)},
			headBlock: 100,
			wantErr: &ConfigCompatError{
				What:          "EIP-170 fork block",
				StoredBlock:   big.NewInt(10),
				NewBlock:      big.NewInt(20),
				RewindToBlock: 9,
			},
		},
		// SYSCOIN
		{
			stored:    &ChainConfig{LibertyBlock: big.NewInt(100)},
			new:       &ChainConfig{LibertyBlock: big.NewInt(200)},
			headBlock: 99,
			wantErr:   nil,
		},
		{
			stored:    &ChainConfig{LibertyBlock: big.NewInt(100)},
			new:       &ChainConfig{LibertyBlock: big.NewInt(200)},
			headBlock: 150,
			wantErr: &ConfigCompatError{
				What:          "Liberty fork block",
				StoredBlock:   big.NewInt(100),
				NewBlock:      big.NewInt(200),
				RewindToBlock: 99,
			},
		},
	}

	for _, test := range tests {
		err := test.stored.CheckCompatible(test.new, test.headBlock, test.headTimestamp)
		if !reflect.DeepEqual(err, test.wantErr) {
			t.Errorf("error mismatch:\nstored: %v\nnew: %v\nheadBlock: %v\nheadTimestamp: %v\nerr: %v\nwant: %v", test.stored, test.new, test.headBlock, test.headTimestamp, err, test.wantErr)
		}
	}
}

func TestConfigRules(t *testing.T) {
	c := &ChainConfig{
		LondonBlock:  new(big.Int),
		ShanghaiTime: newUint64(500),
	}
	var stamp uint64
	if r := c.Rules(big.NewInt(0), true, stamp); r.IsShanghai {
		t.Errorf("expected %v to not be shanghai", stamp)
	}
	stamp = 500
	if r := c.Rules(big.NewInt(0), true, stamp); !r.IsShanghai {
		t.Errorf("expected %v to be shanghai", stamp)
	}
	stamp = math.MaxInt64
	if r := c.Rules(big.NewInt(0), true, stamp); !r.IsShanghai {
		t.Errorf("expected %v to be shanghai", stamp)
	}

	// SYSCOIN
	c = &ChainConfig{
		NexusBlock:   big.NewInt(10),
		LibertyBlock: big.NewInt(20),
	}
	if r := c.Rules(big.NewInt(15), true, 0); !r.IsNexus || r.IsLiberty {
		t.Errorf("expected block 15 to be nexus-only")
	}
	if r := c.Rules(big.NewInt(20), true, 0); !r.IsNexus || !r.IsLiberty {
		t.Errorf("expected block 20 to be liberty")
	}
}

func TestTimestampCompatError(t *testing.T) {
	require.Equal(t, new(ConfigCompatError).Error(), "")

	errWhat := "Shanghai fork timestamp"
	require.Equal(t, newTimestampCompatError(errWhat, nil, newUint64(1681338455)).Error(),
		"mismatching Shanghai fork timestamp in database (have timestamp nil, want timestamp 1681338455, rewindto timestamp 1681338454)")

	require.Equal(t, newTimestampCompatError(errWhat, newUint64(1681338455), nil).Error(),
		"mismatching Shanghai fork timestamp in database (have timestamp 1681338455, want timestamp nil, rewindto timestamp 1681338454)")

	require.Equal(t, newTimestampCompatError(errWhat, newUint64(1681338455), newUint64(600624000)).Error(),
		"mismatching Shanghai fork timestamp in database (have timestamp 1681338455, want timestamp 600624000, rewindto timestamp 600623999)")

	require.Equal(t, newTimestampCompatError(errWhat, newUint64(0), newUint64(1681338455)).Error(),
		"mismatching Shanghai fork timestamp in database (have timestamp 0, want timestamp 1681338455, rewindto timestamp 0)")
}

func TestCheckConfigForkOrderBPO(t *testing.T) {
	tests := []struct {
		name                     string
		osaka, amsterdam, bogota *uint64
		bpo1, bpo2, bpo3, bpo4   *uint64
		wantErr                  bool
	}{
		{name: "bpo3 before amsterdam", osaka: newUint64(0), bpo1: newUint64(0), bpo2: newUint64(0), bpo3: newUint64(10), amsterdam: newUint64(20), wantErr: true},
		{name: "bpo2 before amsterdam", osaka: newUint64(0), bpo1: newUint64(0), bpo2: newUint64(10), amsterdam: newUint64(20)},
		{name: "bpo after amsterdam", osaka: newUint64(0), bpo1: newUint64(0), bpo2: newUint64(0), amsterdam: newUint64(0), bpo3: newUint64(15000)},
		{name: "bpo transition after amsterdam", osaka: newUint64(0), amsterdam: newUint64(0), bpo3: newUint64(0), bpo4: newUint64(15000)},
		{name: "bpo with bogota", osaka: newUint64(0), bpo1: newUint64(0), bpo2: newUint64(0), amsterdam: newUint64(0), bogota: newUint64(100), bpo3: newUint64(100)},
		{name: "bpo before osaka", osaka: newUint64(10), bpo1: newUint64(5), wantErr: true},
		{name: "bpo out of order", osaka: newUint64(0), bpo3: newUint64(20), bpo4: newUint64(10), wantErr: true},
		{name: "amsterdam before osaka", osaka: newUint64(10), amsterdam: newUint64(5), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := *MergedTestChainConfig
			config.OsakaTime = tt.osaka
			config.AmsterdamTime = tt.amsterdam
			config.BogotaTime = tt.bogota
			config.BPO1Time, config.BPO2Time, config.BPO3Time, config.BPO4Time = tt.bpo1, tt.bpo2, tt.bpo3, tt.bpo4
			config.BlobScheduleConfig = &BlobScheduleConfig{
				Cancun: DefaultCancunBlobConfig,
				Prague: DefaultPragueBlobConfig,
				BPO1:   DefaultBPO1BlobConfig,
				BPO2:   DefaultBPO2BlobConfig,
				BPO3:   DefaultBPO3BlobConfig,
				BPO4:   DefaultBPO4BlobConfig,
			}
			err := config.CheckConfigForkOrder()
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
