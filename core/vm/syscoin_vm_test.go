// Copyright 2026 The Syscoin Developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// SYSCOIN: exercise NEVM fork selection and block-scoped reads through upstream VM APIs.
package vm

import (
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/params"
	"github.com/stretchr/testify/require"
)

func TestSyscoinForkTables(t *testing.T) {
	for _, cfg := range []*params.ChainConfig{params.SyscoinChainConfig, params.TanenbaumChainConfig} {
		t.Run(cfg.ChainID.String(), func(t *testing.T) {
			for _, height := range []*big.Int{big.NewInt(0), cfg.LondonBlock, cfg.RolluxBlock, cfg.ShanghaiBlock, cfg.NexusBlock, cfg.LibertyBlock} {
				rules := cfg.Rules(height, true, 0)
				// Both legacy NEVM genesis files activate EIP-170 implicitly via EIP-158.
				require.True(t, rules.IsEIP158 && rules.IsEIP170)
				require.NoError(t, CheckMaxCodeSize(&rules, params.MaxCodeSize))
				require.ErrorIs(t, CheckMaxCodeSize(&rules, params.MaxCodeSize+1), ErrMaxCodeSizeExceeded)
				table, err := LookupInstructionSet(rules)
				require.NoError(t, err)
				require.Equal(t, GasExtStep, table[SYSBLOCKHASH].constantGas)
				require.Equal(t, rules.IsShanghai, table[PUSH0].HasCost())
				for _, op := range []OpCode{TLOAD, TSTORE, MCOPY} {
					require.Equal(t, rules.IsLiberty, table[op].HasCost())
				}
				for _, op := range []OpCode{BLOBHASH, BLOBBASEFEE, SLOTNUM} {
					require.False(t, table[op].HasCost())
				}
				contracts := ActivePrecompiledContracts(rules)
				addrs := ActivePrecompiles(rules)
				require.Len(t, addrs, len(contracts))
				for _, addr := range addrs {
					require.Contains(t, contracts, addr)
				}
				for index := byte(0x61); index <= 0x67; index++ {
					addr := common.BytesToAddress([]byte{index})
					_, enabled := contracts[addr]
					expected := rules.IsNexus && index < 0x67 || rules.IsRollux && index == 0x63
					require.Equal(t, expected, enabled, "height %s precompile %#x", height, index)
				}
			}
		})
	}
	ethereum, err := LookupInstructionSet(params.Rules{IsShanghai: true})
	require.NoError(t, err)
	require.False(t, ethereum[SYSBLOCKHASH].HasCost())
	require.NotContains(t, ActivePrecompiledContracts(params.Rules{IsPrague: true}), common.HexToAddress("0x63"))
}

func TestSyscoinHistoricalOpcodes(t *testing.T) {
	// Leave the tracer unset. An accidental switch to the generated Ethereum
	// dispatch would skip SYSBLOCKHASH and replace DIFFICULTY with PREVRANDAO.
	cfg := params.SyscoinChainConfig
	for _, height := range []*big.Int{cfg.ShanghaiBlock, cfg.LibertyBlock} {
		ctx := BlockContext{
			BlockNumber: height, Difficulty: big.NewInt(123), Random: &common.Hash{31: 42},
			ReadSYSHash: func(n uint64) []byte { return common.BigToHash(new(big.Int).SetUint64(n)).Bytes() },
		}
		evm := NewEVM(ctx, nil, cfg, Config{})
		for _, n := range []uint64{height.Uint64() - 50001, height.Uint64() - 50000, height.Uint64() - 1, height.Uint64()} {
			code := binary.BigEndian.AppendUint64([]byte{byte(PUSH8)}, n)
			code = append(code, byte(SYSBLOCKHASH), byte(PUSH0), byte(MSTORE),
				byte(DIFFICULTY), byte(PUSH1), 32, byte(MSTORE), byte(PUSH1), 64, byte(PUSH0), byte(RETURN))
			c := NewContract(common.Address{}, common.Address{}, nil, NewGasBudget(1000, 0), nil)
			c.SetCallCode(common.Hash{}, code)
			out, err := evm.Run(c, nil, false)
			require.NoError(t, err)
			require.Len(t, out, 64)
			var expected common.Hash
			if n >= height.Uint64()-50000 && n < height.Uint64() {
				expected = common.BigToHash(new(big.Int).SetUint64(n))
			}
			require.Equal(t, expected, common.Hash(out[:32]))
			require.Equal(t, common.BigToHash(ctx.Difficulty), common.Hash(out[32:]))
		}
	}
}

func TestSyscoinMetadataIsBlockLocal(t *testing.T) {
	rules := params.Rules{IsSyscoin: true, IsNexus: true, IsProofReceipt: true}
	cache := NewPrecompileCache()
	key := common.HexToHash("0x1234")
	da, proof := common.HexToAddress("0x63"), common.HexToAddress("0x67")
	receipt := append([]byte{0x19, 0x8a, 0x27, 0xaa}, key[:]...)
	lookup := func(readProof ReadDataHashFunc, addr common.Address) PrecompiledContract {
		evm := &EVM{
			Context: BlockContext{
				ReadDataHash:  func(h common.Hash) []byte { return h.Bytes() },
				ReadProofHash: readProof,
			},
			precompiles: *activePrecompiledContracts(rules),
		}
		p, ok := evm.precompile(addr)
		require.True(t, ok)
		_, cacheable := precompileCacheKey(p, receipt)
		require.False(t, cacheable)
		return p
	}
	present := lookup(func(h common.Hash) []byte { return h.Bytes() }, proof)
	absent := lookup(func(common.Hash) []byte { return nil }, proof)
	for _, tc := range []struct {
		p     PrecompiledContract
		addr  common.Address
		input []byte
		want  common.Hash
	}{
		{lookup(nil, da), da, key[:], key},
		{present, proof, receipt, key},
		{absent, proof, receipt, common.Hash{}},
		{present, proof, receipt, key},
	} {
		gas := NewGasBudget(params.SYSDataHashGas, 0)
		got, left, err := RunPrecompiledContract(nil, tc.p, tc.addr, tc.input, gas, nil, rules, cache)
		require.NoError(t, err)
		require.Equal(t, tc.want.Bytes(), got)
		require.Equal(t, params.SYSDataHashGas, left.Used(gas))
	}
	_, err := lookup(nil, proof).Run(receipt)
	require.Error(t, err)
	_, err = present.Run(key[:])
	require.Error(t, err)
}
