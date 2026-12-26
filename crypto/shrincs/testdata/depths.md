# SHRINCS depth vectors

`depths.json` contains signatures from the SHA-256 profile in zkSYS
`supporting_crates/dev-shrincs` with `sha2` 0.10.9. The reference crate
derives from AppliedPQC/shrincs-rs revision
`0ba917d9f0a9989d033d9fc2a31b97de9e1de35f` and includes the eight-byte
zero pad before the grind counter. The public test seed and digest match
`api/tests/frame_contract_vm.rs`. Depths 2 and 3 cover Pali's 564-byte
and 580-byte compact signatures. Depths 8 and 9 cross the gas threshold.
Depths 64 and 65 exercise the eight-byte index limit. Depth 255 reaches
the maximum authentication path.

The reference generator uses a public synthetic key for tests only. It
encodes the public key, digest and signature as lowercase hex without a
prefix. Both verifiers checked each signature before export.

```rust
use dev_shrincs::{fixed, keygen, sign, verify, Structure};
let (sk, pk) = keygen(&[0x57; 48], Structure::unbalanced(255)).unwrap();
let digest = [0x57; 32];
for depth in [2u8, 3, 8, 9, 64, 65, 255] {
    let sig = sign(&digest, b"", &sk, Some(u64::from(depth - 1)), None).unwrap();
    assert_eq!(sig[0], 255 - depth);
    assert!(verify(&digest, &sig, b"", &pk));
    assert!(fixed::verify(&digest, &sig, &pk));
}
```
