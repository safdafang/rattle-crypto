<p align="center">
  <img src="docs/assets/banner.png" alt="rattle-crypto: formally verified cryptography for Rattle and AnTT" width="100%">
</p>

<p align="center">
  <a href="https://github.com/safdafang/rattle-crypto/actions/workflows/ci.yml"><img src="https://github.com/safdafang/rattle-crypto/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/safdafang/rattle-crypto/releases"><img src="https://img.shields.io/github/v/release/safdafang/rattle-crypto?color=58a6ff" alt="Release"></a>
  <img src="https://img.shields.io/badge/rattle-0.1.0-b84a27" alt="Rattle 0.1.0">
  <img src="https://img.shields.io/badge/proved-12%2F12%20crates-1b7a4b" alt="Proved 12/12">
  <img src="https://img.shields.io/badge/unsafe%20%2F%20axioms-0%20%2F%200-1b7a4b" alt="Zero unsafe, zero axioms">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-334ec2" alt="Apache-2.0"></a>
</p>

<p align="center">
  <b>End-to-end verified cryptography for Rattle.</b><br>
  Constant-time symmetric, safe 8x SIMD, and Curve25519 primitives compiled under <code>#![total]</code>,<br>
  checked in AnTT down to x86-64 machine-code verdicts with zero <code>unsafe</code> and zero axioms.
</p>

<p align="center">
  <a href="#crates">Crates</a> &middot;
  <a href="#see-it-in-action">Demo</a> &middot;
  <a href="#formal-guarantees">Formal guarantees</a> &middot;
  <a href="#usage">Usage</a> &middot;
  <a href="#building-and-proving">Build &amp; prove</a> &middot;
  <a href="#security">Security</a>
</p>

## Why

Cryptographic code fails in predictable ways: out-of-bounds slice indexing, silent integer overflow in multi-limb arithmetic, secret-dependent branches on authentication tags or scalar carries, unrejected low-order elliptic-curve points, and plaintext leaked from partially decrypted buffers when MAC verification fails.

**rattle-crypto** implements a modular, zero-allocation symmetric and elliptic-curve stack in [Rattle](https://github.com/anthropics/rattle) where every crate builds as `#![total]` with AnTT proofs and zero `proved = False` escape hatches. Every crate is standalone in Bazel so downstream projects can pull only what they need or depend on the umbrella target `//:rattle_crypto`.

## See it in action

<p align="center">
  <img src="docs/assets/demo.gif" alt="bazel test running contracts, AnTT proofs, x86-64 verdicts, and RFC test vectors" width="820">
</p>

## Crates

| Target | Standard | Highlights |
|---|---|---|
| `//ct:crypto_ct` | Constant-time | `ct_select_u8`, `ct_eq`, `ct_eq_16`, `ct_eq_32`, `ct_is_zero*`, `zeroize*` |
| `//sha256:crypto_sha256` | FIPS 180-4 | Streaming `Sha256`, one-shot `digest`, `compress_slice` |
| `//sha512:crypto_sha512` | FIPS 180-4 | Streaming `Sha512` with 128-bit bit-length counter, `digest` |
| `//blake3:crypto_blake3` | BLAKE3 | Zero-allocation Merkle-tree `Hasher`, `hash`, `keyed_hash`, `derive_key`, XOF |
| `//hmac:crypto_hmac` | RFC 2104 / 4231 | Streaming `HmacSha256`, `mac`, constant-time `verify` |
| `//hkdf:crypto_hkdf` | RFC 5869 | `extract`, statically-bounded `expand`, `expand_checked`, `derive` |
| `//chacha20:crypto_chacha20` | RFC 8439 | Scalar `block`/`apply_keystream` + safe 8-block `u32x8` SIMD `apply_keystream_simd` |
| `//poly1305:crypto_poly1305` | RFC 8439 | Constant-time radix-2^26 `Poly1305`, proved algebraic multiplication `mod (2^130 - 5)` |
| `//aead:crypto_aead` | RFC 8439 | Encrypt-then-MAC `seal_in_place` / `open_in_place`, proved round-trip and failure zeroization |
| `//x25519:crypto_x25519` | RFC 7748 | Radix-2^51 `GF(2^255 - 19)` proved algebraically `mod (2^255 - 19)`, `x25519`, `diffie_hellman` |
| `//ed25519:crypto_ed25519` | RFC 8032 | Fast `a = -1` doubling, branchless `mod L` scalars, `sign`, `verify`, `verify_strict` |
| `//:rattle_crypto` | Umbrella | Re-exports all 11 crates with an end-to-end authenticated channel test |

## Formal guarantees

Every target in this repository satisfies the following static policy enforced in [CI](.github/workflows/ci.yml):

- **Zero `unsafe` blocks**, **zero AnTT `axiom` declarations**, **zero `?` proof holes**, and **zero `proved = False` targets**.
- **Totality and memory safety**: every loop carries an explicit termination measure and invariant in `proofs/Invariants.antt`; every slice index and integer cast is proved in bounds.
- **Algebraic field arithmetic over `GF(2^255 - 19)`**: `fe_add`, `fe_sub`, `fe_neg`, `fe_mul`, `fe_sq`, `fe_mul_small`, and `fe_carry_54` are proved in AnTT to compute the exact residue modulo `2^255 - 19` alongside strict radix-2^51 limb bounds (`FeBounds`).
- **Algebraic Poly1305 reduction over `GF(2^130 - 5)`**: `Poly1305::mul_acc` is proved in AnTT to compute the exact product modulo `2^130 - 5` with overflow-free radix-2^26 limb bounds (`LimbBounds`).
- **Constant-time comparison and zero-check soundness**: `ct::ct_eq` is proved logically equivalent to bytewise equality (`BytesEq`), `ct::ct_is_zero` is proved equivalent to `AllZero`, and `ct::zeroize` is proved to leave every byte zeroed.
- **Safe X25519 Diffie-Hellman**: `x25519::diffie_hellman` rejects all Curve25519 low-order points in constant time and proves `result.0 == true -> not (AllZero result.1)`.
- **Strict Ed25519 verification and branchless scalars**: `ed25519::verify_strict` rejects non-canonical encodings, `S >= L`, and small-order torsion keys/points (`[8]P == O`); scalar reduction and carry propagation run in fixed-iteration branchless arithmetic.
- **Fail-closed AEAD and round-trip soundness**: `aead::open_in_place` proves `result == false -> AllZero buffer.new` on authentication failure, while `aead_round_trip` pairs `seal_in_place` and `open_in_place` with `chacha20::xor_involution` to prove exact plaintext recovery on valid tags.
- **Static HKDF output bound**: `hkdf::expand` enforces `okm.len() <= 255 * 32` at compile time, while `hkdf::expand_checked` zeroizes the output buffer when a runtime length exceeds the limit.

## Usage

Depend on individual crates or the umbrella library from your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "channel_demo",
    deps = [
        "@rattle//library/std",
        "@rattle_crypto//:rattle_crypto",
    ],
)
```

End-to-end key exchange, strict transcript signing, key derivation, and authenticated encryption:

```rust
use rattle_crypto::{aead, blake3, ct, ed25519, hkdf, x25519};

let (ok_dh, shared) = x25519::diffie_hellman(&alice_sk, &bob_pk);
assert!(ok_dh);

let sig = ed25519::sign(&identity_seed, &transcript);
assert!(ed25519::verify_strict(&identity_pk, &transcript, &sig));

let transcript_hash = blake3::hash(&transcript);
let mut material = [0u8; 44];
hkdf::derive(&transcript_hash, &shared, b"channel-v1", &mut material);

let tag = aead::seal_in_place(&key, &nonce, &transcript_hash, &mut payload);
let ok = aead::open_in_place(&key, &nonce, &transcript_hash, &mut payload, &tag);
ct::zeroize(&mut material);
```

## Building and proving

With the prebuilt Docker toolchain (Linux x86-64 with AVX2):

```sh
docker run --rm -v "$PWD":/workspace -w /workspace ghcr.io/rattle-tools/rattle:0.1.0 \
  bazel test --override_module=rattle=/opt/rattle/rattle //...
```

With a local Rattle checkout configured in `user.bazelrc`:

```sh
echo "common --override_module=rattle=/path/to/rattle/rattle" > user.bazelrc
bazel test //...
```

All 12 test targets validate official test vectors from FIPS 180-4 (SHA-256, SHA-512), BLAKE3, RFC 4231 (HMAC-SHA256), RFC 5869 (HKDF-SHA256), RFC 8439 (ChaCha20 scalar + 8x SIMD, Poly1305, ChaCha20-Poly1305), RFC 7748 (X25519 including 1,000 iterations and low-order rejection), and RFC 8032 (Ed25519 + strict torsion rejection).

## Security

Upstream Rattle and AnTT are unmaintained research previews and have not undergone an independent cryptographic or compiler security audit. Constant-time operations are written branchlessly at the source level, while machine-code constant-time preservation and dead-store elimination resistance depend on the compiler backend. See [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
