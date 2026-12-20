<p align="center">
  <img src="docs/assets/banner.png" alt="rattle-crypto: formally verified cryptography for Rattle and AnTT" width="100%">
</p>

<p align="center">
  <a href="https://github.com/safdafang/rattle-crypto/actions/workflows/ci.yml"><img src="https://github.com/safdafang/rattle-crypto/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/safdafang/rattle-crypto/releases"><img src="https://img.shields.io/github/v/release/safdafang/rattle-crypto?color=58a6ff" alt="Release"></a>
  <img src="https://img.shields.io/badge/rattle-0.1.0-b84a27" alt="Rattle 0.1.0">
  <img src="https://img.shields.io/badge/proved-14%2F14%20crates-1b7a4b" alt="Proved 14/14">
  <img src="https://img.shields.io/badge/unsafe%20%2F%20axioms-0%20%2F%200-1b7a4b" alt="Zero unsafe, zero axioms">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-334ec2" alt="Apache-2.0"></a>
</p>

<p align="center">
  <b>End-to-end verified classical and post-quantum cryptography for Rattle.</b><br>
  Constant-time symmetric, safe 8-way AVX2 SIMD, Curve25519, and FIPS 203 ML-KEM-768 compiled under <code>#![total]</code>,<br>
  checked in AnTT down to x86-64 machine-code verdicts with zero <code>unsafe</code> and zero axioms.
</p>

<p align="center">
  <a href="#crates">Crates</a> &middot;
  <a href="#see-it-in-action">Demo</a> &middot;
  <a href="#formal-guarantees">Formal guarantees</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#differential-testing">Differential testing</a> &middot;
  <a href="#usage">Usage</a> &middot;
  <a href="#building-and-proving">Build &amp; prove</a> &middot;
  <a href="#security">Security</a>
</p>

## Why

Cryptographic code fails in predictable ways: out-of-bounds slice indexing, silent integer overflow in multi-limb arithmetic, secret-dependent branches on authentication tags or scalar carries, unrejected low-order elliptic-curve points, malformed lattice public keys, and plaintext leaked from partially decrypted buffers when MAC verification fails.

**rattle-crypto** implements a modular, zero-allocation classical and post-quantum stack in [Rattle](https://github.com/anthropics/rattle) where every crate builds as `#![total]` with AnTT proofs and zero `proved = False` escape hatches. Every crate is standalone in Bazel so downstream projects can pull only what they need or depend on the umbrella target `//:rattle_crypto`.

## See it in action

<p align="center">
  <img src="docs/assets/demo.gif" alt="bazel test running contracts, AnTT proofs, x86-64 verdicts, and RFC test vectors" width="820">
</p>

## Crates

| Target | Standard | Highlights |
|---|---|---|
| `//ct:crypto_ct` | Constant-time | `ct_select_u8`, `ct_select_32`, `ct_eq`, `ct_eq_16`, `ct_eq_32`, `ct_is_zero*`, `zeroize*` |
| `//sha256:crypto_sha256` | FIPS 180-4 | Streaming `Sha256`, one-shot `digest`, `compress_slice` |
| `//sha512:crypto_sha512` | FIPS 180-4 | Streaming `Sha512` with 128-bit bit-length counter, `digest` |
| `//sha3:crypto_sha3` | FIPS 202 | Keccak-f[1600], streaming `Sha3_256`, `Sha3_512`, `Shake128`, `Shake256` XOF readers |
| `//blake3:crypto_blake3` | BLAKE3 | Zero-allocation Merkle `Hasher` with safe 8-chunk `u32x8` SIMD (`1.44 GiB/s`), `keyed_hash`, `derive_key`, XOF |
| `//hmac:crypto_hmac` | RFC 2104 / 4231 | Streaming `HmacSha256`, `mac`, constant-time `verify` |
| `//hkdf:crypto_hkdf` | RFC 5869 | `extract`, statically-bounded `expand`, `expand_checked`, `derive` |
| `//chacha20:crypto_chacha20` | RFC 8439 | Scalar `block`/`apply_keystream` + safe 8-block `u32x8` SIMD `apply_keystream_simd` (`1.00 GiB/s`) |
| `//poly1305:crypto_poly1305` | RFC 8439 | Constant-time radix-2^26 `Poly1305`, proved algebraic multiplication `mod (2^130 - 5)` |
| `//aead:crypto_aead` | RFC 8439 | Encrypt-then-MAC `seal_in_place` / `open_in_place`, proved round-trip and failure zeroization |
| `//x25519:crypto_x25519` | RFC 7748 | Radix-2^51 `GF(2^255 - 19)` proved algebraically `mod (2^255 - 19)`, `x25519`, `diffie_hellman` |
| `//ed25519:crypto_ed25519` | RFC 8032 | Fast `a = -1` doubling, branchless `mod L` scalars, `sign`, `verify`, `verify_strict` |
| `//mlkem:crypto_mlkem` | FIPS 203 | Post-quantum ML-KEM-768 with proved division-free `mod 3329` arithmetic, `validate_ek`, implicit rejection |
| `//:rattle_crypto` | Umbrella | Re-exports all 13 crates with a hybrid X25519 + ML-KEM-768 + Ed25519 authenticated channel test |

## Formal guarantees

Every target in this repository satisfies the following static policy enforced in [CI](.github/workflows/ci.yml):

- **Zero `unsafe` blocks**, **zero AnTT `axiom` declarations**, **zero `?` proof holes**, and **zero `proved = False` targets**.
- **Totality and memory safety**: every loop carries an explicit termination measure and invariant in `proofs/Invariants.antt`; every slice index and integer cast is proved in bounds.
- **Algebraic field arithmetic over `GF(2^255 - 19)`**: `fe_add`, `fe_sub`, `fe_neg`, `fe_mul`, `fe_sq`, `fe_mul_small`, and `fe_carry_54` are proved in AnTT to compute the exact residue modulo `2^255 - 19` alongside strict radix-2^51 limb bounds (`FeBounds`).
- **Algebraic Poly1305 reduction over `GF(2^130 - 5)`**: `Poly1305::mul_acc` is proved in AnTT to compute the exact product modulo `2^130 - 5` with overflow-free radix-2^26 limb bounds (`LimbBounds`).
- **Algebraic ML-KEM-768 field and compression proofs over `Z_3329`**: `barrett_reduce`, `add_mod_q`, `sub_mod_q`, `mul_mod_q`, `compress_{1,4,10}`, and `decompress_{1,4,10}` are branchless, division-free, and proved in AnTT to match the exact FIPS 203 modular arithmetic and rounding specifications. `encaps_internal` validates encapsulation keys per FIPS 203 Section 7.2, and `decaps_internal` performs constant-time implicit rejection via `ct::ct_select_32`.
- **Safe `u32x8` AVX2 SIMD without `unsafe`**: both `blake3` (8-chunk parallel hashing) and `chacha20` (8-block parallel keystream) compile under `#![total]` over `core::simd::u32x8`.
- **Constant-time comparison and zero-check soundness**: `ct::ct_eq` is proved logically equivalent to bytewise equality (`BytesEq`), `ct::ct_is_zero` is proved equivalent to `AllZero`, `ct::ct_select_32` is proved exact for both branches, and `ct::zeroize` is proved to leave every byte zeroed.
- **Safe X25519 Diffie-Hellman**: `x25519::diffie_hellman` rejects all Curve25519 low-order points in constant time and proves `result.0 == true -> not (AllZero result.1)`.
- **Strict Ed25519 verification and branchless scalars**: `ed25519::verify_strict` rejects non-canonical encodings, `S >= L`, and small-order torsion keys/points (`[8]P == O`); scalar reduction and carry propagation run in fixed-iteration branchless arithmetic.
- **Fail-closed AEAD and round-trip soundness**: `aead::open_in_place` proves `result == false -> AllZero buffer.new` on authentication failure, while `aead_round_trip` pairs `seal_in_place` and `open_in_place` with `chacha20::xor_involution` to prove exact plaintext recovery on valid tags.
- **Static HKDF output bound**: `hkdf::expand` enforces `okm.len() <= 255 * 32` at compile time, while `hkdf::expand_checked` zeroizes the output buffer when a runtime length exceeds the limit.

## Benchmarks

Measured with `bazel run //benches:crypto_bench` (`o3 = True`, single thread, Intel Core i7-10750H x86-64 AVX2 inside Linux container, 64 KiB buffer for symmetric primitives):

| Primitive | Throughput / Latency | Notes |
|---|---|---|
| `blake3` (8-way `u32x8` SIMD) | **1,442.6 MiB/s** | **4.95x** over scalar (`291.5 MiB/s`), zero `unsafe` |
| `poly1305` | **1,226.5 MiB/s** | Proved `mod (2^130 - 5)` radix-2^26 |
| `chacha20` (8-block `u32x8` SIMD) | **1,003.1 MiB/s** | **2.18x** over scalar (`459.4 MiB/s`), zero `unsafe` |
| `sha512` | 380.2 MiB/s | Scalar FIPS 180-4 |
| `chacha20-poly1305` AEAD seal | 328.2 MiB/s | Scalar ChaCha20 + Poly1305 (`IsXorStream` proved) |
| `sha3-256` | 225.3 MiB/s | Lane-aligned Keccak-f[1600] |
| `sha256` | 219.9 MiB/s | Scalar FIPS 180-4 |
| `x25519 diffie_hellman` | **56.7 us/op** | **17,633 ops/s**, proved `GF(2^255 - 19)` |
| `ml-kem-768 keygen` | **60.4 us/op** | **16,549 ops/s**, FIPS 203 |
| `ml-kem-768 encaps` | **80.3 us/op** | **12,441 ops/s**, includes Section 7.2 `ek` check |
| `ml-kem-768 decaps` | **101.2 us/op** | **9,875 ops/s**, constant-time implicit rejection |
| `ed25519 sign` | 209.1 us/op | 4,781 ops/s |
| `ed25519 verify_strict` | 234.5 us/op | 4,264 ops/s, includes `[8]P` torsion check |

## Differential testing

In addition to official unit test vectors from FIPS 180-4, FIPS 202, FIPS 203, BLAKE3, RFC 4231, RFC 5869, RFC 8439, RFC 7748, and RFC 8032, CI runs [tools/diff_test.py](tools/diff_test.py) against **OpenSSL 3 (`libcrypto.so.3`)** and the **10,000-iteration FIPS 203 ML-KEM-768 accumulated vector** from Go's FIPS 140-3 test suite (`8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc`):

```sh
bazel build //tools/diff_oracle:diff_oracle
python3 tools/diff_test.py --binary "$(bazel info bazel-bin)/tools/diff_oracle/diff_oracle" --cases 500 --mlkem-iters 10000
```

Each CI run executes **17,650 randomized differential checks** across SHA-256, SHA-512, SHA3-256, SHA3-512, SHAKE128, SHAKE256, HMAC-SHA256, HKDF-SHA256, ChaCha20 (scalar + 8x SIMD + wraparound), Poly1305, ChaCha20-Poly1305 (valid + forged zeroization), X25519, Ed25519, BLAKE3 (8-way SIMD vs scalar up to 24 KiB), and 10,000 ML-KEM-768 keygen/encaps/decaps/rejection rounds with zero mismatches.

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

End-to-end post-quantum hybrid key exchange (X25519 + ML-KEM-768), strict Ed25519 signing, key derivation, and authenticated encryption:

```rust
use rattle_crypto::{aead, blake3, ct, ed25519, hkdf, mlkem, x25519};

let (ok_dh, x25519_ss) = x25519::diffie_hellman(&alice_sk, &bob_pk);
assert!(ok_dh);

let mut kem_ct = [0u8; mlkem::CT_LEN];
let mut kem_ss = [0u8; mlkem::SS_LEN];
assert!(mlkem::encaps_internal(&ek, &m_seed, &mut kem_ct, &mut kem_ss));
let kem_ss_dec = mlkem::decaps_internal(&dk, &kem_ct);
assert!(ct::ct_eq_32(&kem_ss, &kem_ss_dec));

let sig = ed25519::sign(&identity_seed, &transcript);
assert!(ed25519::verify_strict(&identity_pk, &transcript, &sig));

let transcript_hash = blake3::hash(&transcript);
let mut material = [0u8; 44];
hkdf::derive(&transcript_hash, &hybrid_ikm, b"hybrid-channel-v1", &mut material);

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

## Security

Upstream Rattle and AnTT are unmaintained research previews and have not undergone an independent cryptographic or compiler security audit. Constant-time operations are written branchlessly at the source level, while machine-code constant-time preservation and dead-store elimination resistance depend on the compiler backend. See [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
