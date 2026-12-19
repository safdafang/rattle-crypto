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
  Constant-time symmetric and Curve25519 primitives compiled under <code>#![total]</code>,<br>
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

Cryptographic code fails in predictable ways: out-of-bounds slice indexing, silent integer overflow in multi-limb arithmetic, secret-dependent branches on authentication tags, and plaintext leaked from partially decrypted buffers when MAC verification fails.

**rattle-crypto** implements a modular, zero-allocation symmetric and elliptic-curve stack in [Rattle](https://github.com/anthropics/rattle) where every crate builds as `#![total]` with AnTT contracts and zero `proved = False` escape hatches. Every crate is standalone in Bazel so downstream projects can pull only what they need or depend on the umbrella target `//:rattle_crypto`.

## See it in action

<p align="center">
  <img src="docs/assets/demo.gif" alt="bazel test running contracts, AnTT proofs, x86-64 verdicts, and RFC test vectors" width="820">
</p>

## Crates

| Target | Standard | Highlights |
|---|---|---|
| `//ct:crypto_ct` | Constant-time | `ct_select_u8`, `ct_eq`, `ct_eq_16`, `ct_eq_32`, `zeroize*` |
| `//sha256:crypto_sha256` | FIPS 180-4 | Streaming `Sha256`, one-shot `digest`, `compress_slice` |
| `//sha512:crypto_sha512` | FIPS 180-4 | Streaming `Sha512` with 128-bit bit-length counter, `digest` |
| `//blake3:crypto_blake3` | BLAKE3 | Zero-allocation Merkle-tree `Hasher`, `hash`, `keyed_hash`, `derive_key`, XOF |
| `//hmac:crypto_hmac` | RFC 2104 / 4231 | Streaming `HmacSha256`, `mac`, constant-time `verify` |
| `//hkdf:crypto_hkdf` | RFC 5869 | `extract`, statically-bounded `expand`, `expand_checked`, `derive` |
| `//chacha20:crypto_chacha20` | RFC 8439 | `quarter_round`, `block`, `apply_keystream` |
| `//poly1305:crypto_poly1305` | RFC 8439 | Constant-time radix-2^26 streaming `Poly1305`, `pad16`, `mac`, `verify` |
| `//aead:crypto_aead` | RFC 8439 | Encrypt-then-MAC `seal_in_place` and `open_in_place` |
| `//x25519:crypto_x25519` | RFC 7748 | Constant-time radix-2^51 `GF(2^255 - 19)` field arithmetic and Montgomery ladder |
| `//ed25519:crypto_ed25519` | RFC 8032 | Complete twisted Edwards addition, constant-time `mod L` scalars, strict `verify` |
| `//:rattle_crypto` | Umbrella | Re-exports all 11 crates with an end-to-end authenticated channel test |

## Formal guarantees

Every target in this repository satisfies the following static policy enforced in [CI](.github/workflows/ci.yml):

- **Zero `unsafe` blocks**, **zero AnTT `axiom` declarations**, **zero `?` proof holes**, and **zero `proved = False` targets**.
- **Totality and memory safety**: every loop carries an explicit termination measure and invariant in `proofs/Invariants.antt`; every slice index and integer cast is proved in bounds.
- **Constant-time comparison soundness**: `ct::ct_eq` is proved logically equivalent to exact bytewise equality (`ct_eq(a, b) == true <-> BytesEq a b`), and `ct::zeroize` is proved to satisfy `AllZero` on exit.
- **Fail-closed AEAD decryption**: `aead::open_in_place` proves `result == false -> AllZero buffer.new`, guaranteeing that unauthenticated bytes are wiped before returning.
- **Functional ChaCha20 equivalence and involution**: `chacha20::block` and `chacha20::apply_keystream` are proved functionally equal to the pure RFC 8439 AnTT specification, alongside `xor_involution`.
- **Overflow-free field and scalar arithmetic**: `poly1305` (radix-2^26), `x25519` (radix-2^51 over `GF(2^255 - 19)`), and `ed25519` (512-bit constant-time `mod L` reduction) carry machine-checked limb bounds across every addition, subtraction, multiplication, and carry step.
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

End-to-end key exchange, transcript signing, key derivation, and authenticated encryption:

```rust
use rattle_crypto::{aead, blake3, ct, ed25519, hkdf, x25519};

let shared = x25519::x25519(&alice_sk, &bob_pk);
let sig = ed25519::sign(&identity_seed, &transcript);
assert!(ed25519::verify(&identity_pk, &transcript, &sig));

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

All 12 test targets validate official test vectors from FIPS 180-4 (SHA-256, SHA-512), BLAKE3, RFC 4231 (HMAC-SHA256), RFC 5869 (HKDF-SHA256), RFC 8439 (ChaCha20, Poly1305, ChaCha20-Poly1305), RFC 7748 (X25519 including 1,000 iterations), and RFC 8032 (Ed25519).

## Security

Upstream Rattle and AnTT are unmaintained research previews and have not undergone an independent cryptographic or compiler security audit. Constant-time properties are written branchlessly at the source level, while machine-code constant-time preservation depends on the compiler backend. See [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
