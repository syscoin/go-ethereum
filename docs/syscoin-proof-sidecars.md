# Verifying a zkSYS proof carried by PoDA

A v1 proof blob is the eight ASCII bytes `SYSGKR01` followed by raw pessimistic GKR/WHIR fallback calldata. It uses the Proth120/Keccak verifier and level-9 Osaka encoding. Core's Blake2s PoDA key is `0x01 || BLAKE2s-256(blob)`. The 2 MiB size limit includes the prefix.

Pack binary wire calldata with `evm poda-proof pack < proof.bin > proof.poda`. The command writes the binary blob to stdout and the algorithm-prefixed key to stderr.

Select a release profile independently of the publisher. Take the chain ID and expected recursion from the release and the wrap address and runtime hash from its reproducible deployment. The runtime hash includes the constructor immutables. This example is from the private qualification of registered edge 6565 on NEVM 31337.

```json
{
  "chainId": "0x7a69",
  "wrap": "0x3218db97db4a97863b44543b6c1767f05b50dde7",
  "wrapCodeHash": "0x110d73d26a4ae29ef3576210e300e3b7a549ac26e63ef8124a792aa61eef5ebd",
  "recursion": "0x2b3c02fd4e4824cd6a736d695ad4a9b5b6cc015602fbfdbc5c7c4189cce29168"
}
```

Retrieve the published bytes from Core using `getnevmblobdata DIGEST true`. Decode its hex payload to binary. Obtain the full batch hash from the settlement inputs and select a canonical NEVM block with the deployed verifier.

```sh
evm poda-proof verify --rpc "$LOCAL_NEVM" --profile release.json \
  --version-hash "$CORE_VERSION_HASH" --block "$NEVM_BLOCK_HASH" \
  --batch "$SETTLEMENT_BATCH_HASH" < recovered.poda
```

The checker recomputes the supplied PoDA key and authenticates the deployed wrap runtime. It calls the wrap on a trusted local NEVM node and requires the two returned words to match the independent batch and recursion exactly. Both RPC operations require the same canonical block hash. The simulated callback leaves the receipt mapping untouched.

The command provides operator qualification. Existing block import continues to receive digest keys from Core. The `0x63` lookup reports membership. Consensus enforcement still requires passing proof data into block execution, binding consumption to the authoritative settlement statement, and defining historical replay when Core has pruned the bytes.

## Binding the publication to a paired block

Export `syscoingetspvproof TXID CORE_BLOCK_HASH` from Core. Run `evm poda-proof verify-published` with the same flags and input as `verify`, plus `--publication core-publication.json`. Choose an execution view after the publication. The `0x61` precompile exposes the preceding 50,000 paired heights.

The checker reconstructs the Core header hash and transaction Merkle root from the stripped type-137 transaction, stripped coinbase and ordered transaction IDs. It matches the signed Blake2s declaration to the blob key and checks the coinbase's NEVM hash, transaction root and receipt root against that NEVM header. At the requested canonical execution view it reads the preceding Core block hash through `0x61` and requires the exact header from the inclusion proof. This check also works with an archived publication record and archived proof bytes on a cold-restored node. The transient `chainlock` field in the export is informational. An absent historical pair, missing proof or mismatched commitment fails qualification.
