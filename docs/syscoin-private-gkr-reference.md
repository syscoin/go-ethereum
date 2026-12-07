# Private GKR proof references

The pilot runs on a Syscoin Nexus chain with ID 31337 and an explicitly configured `privateGkr` fork. Set `block`, `relay` and `relayCodeHash` in the private genesis chain configuration. Deploy the Era proof relay against the independently reproduced GKR verifier key hash. Check its actual immutable runtime against the pinned hash before activation. Existing networks and the full-calldata verifier path keep their existing rules.

Publish the complete `SYSGKR01` envelope as a typed Blake2s Core PoDA item. Put a copy in each executing node’s archive before submitting a reference. The archive is the `poda-proof-archive-v1` directory in the geth instance directory. Use the same command to repair a missing historical entry from any copy with the matching content key.

```sh
evm poda-proof stage --archive "$archive" --version-hash "$typed_key" < proof.poda
evm poda-proof reference --publication publication.json --height "$nevm_height" \
    --version-hash "$typed_key" --batch "$full_statement"
```

The second command emits calldata for a normal signed Ethereum transaction sent directly to the pinned relay. The height is the NEVM height paired with the publication’s Core block. The witness contains the two stripped Core transactions, their Merkle inclusion paths, and the Core header. A reference must name one of the preceding 256 NEVM blocks. The execution client checks the paired Core hash, NEVM ancestor hash, transaction root, and receipt root before reading a single archive file of at most 2 MiB. A reorg changes publication authority even if the content remains in the archive.

The private precompile at `0x67` exposes the wire only in the transaction that declared and authenticated the publication. It performs no network or disk I/O. The relay calls the unchanged wrap verifier and compares the complete returned batch statement and release recursion hash. A mismatch reverts the wrap’s receipt callback. Ordinary settlement still checks that receipt against the Executor’s full batch hash. Publication alone cannot authorize settlement.

## Retention and replay

| Scenario | Result |
| --- | --- |
| A miner has a pending reference and lacks its authenticated content | The miner skips that transaction for this template. Once staged it can include the same signed transaction. |
| A full node imports a block containing an authenticated reference and lacks the bytes | Import stops at its parent with a retryable data-availability error. Restoring the matching bytes permits the same block to be retried. |
| A node reopens a durably validated state | It can read the existing head and proof receipt without reopening the historical blob. |
| A new node replays the reference after ordinary Core blob expiry, or a node rebuilds a lost historical state | It must recover the exact bytes from a retained proof archive and reverify. The 256-block rule is evaluated at the original execution height. |
| The publication or its typed key fails inclusion or belongs to another chain | The relay transaction reverts. An unauthenticated reference triggers no content fetch. |

Operators must retain all inputs needed for re-execution, including authenticated declarations for a non-proof payload that deterministically caused the relay to revert. This pilot provides atomic local staging and deterministic execution. Historical archive distribution, automated hydration and public-network gas calibration remain deployment work. The private charge is 2,000,000 gas per reference in addition to a 200,000-gas precompile call and the actual EVM verifier execution.

## Offline regression fixture

The recorded publication used Core block `3be306d9fe8e636c8b83a7a1958262f49677a8bcfec3984f8cc7eeb1be4f46b7` and its paired NEVM block 1103, `ced6cffd02a5d81877f67fd22ee813fed205126688252c627528b831f36fcccd`. The compressed public fixture contains that block record, the 64,734-byte published envelope, the setup, wrap and receipt adapter bytecodes retrieved at the paired NEVM block, and the private relay initialization bytecode. The wrap was generated from Airbender `e4ae847b2aace4595d204a4858e2c2edaeb21c44`. The three runtime hashes are enforced by the tests. Reproduce the relay with solc 0.8.28, via IR, 200 optimization runs and Cancun, using source names rooted at `l1-contracts/`.

`go test ./core -run TestPrivateGKRRegisteredProof -v` verifies the genuine registered proof, rejects a one-bit statement mismatch and tests unavailable inputs and a replaced pair. `go test ./miner -run TestPrivateProofTemplateImportAndColdReplay -v` uses the same published transaction and proof with a rebuilt Core test header paired to its new test chain. It exercises a signed transaction, normal Syscoin templates, independent block import, missing-data recovery, and restart from already validated state.
