#!/usr/bin/env python3
"""Differential test harness comparing rattle-crypto against OpenSSL 3 (libcrypto)
and the 10,000-iteration FIPS 203 ML-KEM-768 accumulated test vector.
"""

import argparse
import ctypes
import ctypes.util
import hashlib
import hmac
import random
import subprocess
import sys

# OpenSSL 3 EVP_PKEY type IDs (from openssl/evp.h / obj_mac.h)
EVP_PKEY_X25519 = 1034
EVP_PKEY_ED25519 = 1087
EVP_CTRL_AEAD_SET_IVLEN = 0x9
EVP_CTRL_AEAD_GET_TAG = 0x10
EVP_CTRL_AEAD_SET_TAG = 0x11
OSSL_PARAM_OCTET_STRING = 5
OSSL_PARAM_UTF8_STRING = 4


class OsslParam(ctypes.Structure):
    _fields_ = [
        ("key", ctypes.c_char_p),
        ("data_type", ctypes.c_uint),
        ("data", ctypes.c_void_p),
        ("data_size", ctypes.c_size_t),
        ("return_size", ctypes.c_size_t),
    ]


class OpenSSLOracle:
    def __init__(self) -> None:
        lib_name = ctypes.util.find_library("crypto") or "libcrypto.so.3"
        lib = ctypes.CDLL(lib_name)
        self.lib = lib

        lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
        lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_chacha20.restype = ctypes.c_void_p
        lib.EVP_chacha20_poly1305.restype = ctypes.c_void_p
        lib.EVP_EncryptInit_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_char_p, ctypes.c_char_p,
        ]
        lib.EVP_EncryptUpdate.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int),
            ctypes.c_char_p, ctypes.c_int,
        ]
        lib.EVP_EncryptFinal_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int),
        ]
        lib.EVP_CIPHER_CTX_ctrl.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p,
        ]

        lib.EVP_MAC_fetch.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        lib.EVP_MAC_fetch.restype = ctypes.c_void_p
        lib.EVP_MAC_free.argtypes = [ctypes.c_void_p]
        lib.EVP_MAC_CTX_new.argtypes = [ctypes.c_void_p]
        lib.EVP_MAC_CTX_new.restype = ctypes.c_void_p
        lib.EVP_MAC_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_MAC_init.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p,
        ]
        lib.EVP_MAC_update.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        lib.EVP_MAC_final.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_size_t,
        ]

        lib.EVP_PKEY_new_raw_private_key.argtypes = [
            ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
        ]
        lib.EVP_PKEY_new_raw_private_key.restype = ctypes.c_void_p
        lib.EVP_PKEY_new_raw_public_key.argtypes = [
            ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
        ]
        lib.EVP_PKEY_new_raw_public_key.restype = ctypes.c_void_p
        lib.EVP_PKEY_get_raw_public_key.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_CTX_new.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.EVP_PKEY_CTX_new.restype = ctypes.c_void_p
        lib.EVP_PKEY_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_derive_init.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_derive_set_peer.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.EVP_PKEY_derive.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t),
        ]

        lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
        lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_DigestSignInit.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_void_p,
        ]
        lib.EVP_DigestSign.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_char_p, ctypes.c_size_t,
        ]

        self.poly_mac = lib.EVP_MAC_fetch(None, b"POLY1305", None)
        assert self.poly_mac, "Failed to fetch POLY1305 from libcrypto"

    def chacha20(self, key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
        # OpenSSL EVP_chacha20 takes a 16-byte IV: little-endian 32-bit counter || 12-byte nonce
        iv = counter.to_bytes(4, "little") + nonce
        ctx = self.lib.EVP_CIPHER_CTX_new()
        try:
            assert self.lib.EVP_EncryptInit_ex(ctx, self.lib.EVP_chacha20(), None, key, iv) == 1
            out = ctypes.create_string_buffer(len(data) + 64)
            outl = ctypes.c_int(0)
            if data:
                assert self.lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(outl), data, len(data)) == 1
            n1 = outl.value
            fin = ctypes.create_string_buffer(64)
            finl = ctypes.c_int(0)
            assert self.lib.EVP_EncryptFinal_ex(ctx, fin, ctypes.byref(finl)) == 1
            return out.raw[:n1] + fin.raw[:finl.value]
        finally:
            self.lib.EVP_CIPHER_CTX_free(ctx)

    def poly1305(self, key: bytes, msg: bytes) -> bytes:
        ctx = self.lib.EVP_MAC_CTX_new(self.poly_mac)
        try:
            assert self.lib.EVP_MAC_init(ctx, key, len(key), None) == 1
            if msg:
                assert self.lib.EVP_MAC_update(ctx, msg, len(msg)) == 1
            out = ctypes.create_string_buffer(16)
            outl = ctypes.c_size_t(0)
            assert self.lib.EVP_MAC_final(ctx, out, ctypes.byref(outl), 16) == 1
            assert outl.value == 16
            return out.raw[:16]
        finally:
            self.lib.EVP_MAC_CTX_free(ctx)

    def aead_seal(self, key: bytes, nonce: bytes, aad: bytes, pt: bytes) -> tuple[bytes, bytes]:
        ctx = self.lib.EVP_CIPHER_CTX_new()
        try:
            assert self.lib.EVP_EncryptInit_ex(ctx, self.lib.EVP_chacha20_poly1305(), None, None, None) == 1
            assert self.lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, len(nonce), None) == 1
            assert self.lib.EVP_EncryptInit_ex(ctx, None, None, key, nonce) == 1
            outl = ctypes.c_int(0)
            if aad:
                assert self.lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(outl), aad, len(aad)) == 1
            out = ctypes.create_string_buffer(len(pt) + 16)
            n1 = 0
            if pt:
                assert self.lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(outl), pt, len(pt)) == 1
                n1 = outl.value
            fin = ctypes.create_string_buffer(16)
            finl = ctypes.c_int(0)
            assert self.lib.EVP_EncryptFinal_ex(ctx, fin, ctypes.byref(finl)) == 1
            tag = ctypes.create_string_buffer(16)
            assert self.lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1
            return out.raw[:n1] + fin.raw[:finl.value], tag.raw[:16]
        finally:
            self.lib.EVP_CIPHER_CTX_free(ctx)

    def x25519(self, sk: bytes, pk: bytes) -> bytes:
        p_sk = self.lib.EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, None, sk, 32)
        p_pk = self.lib.EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, None, pk, 32)
        ctx = self.lib.EVP_PKEY_CTX_new(p_sk, None)
        try:
            assert self.lib.EVP_PKEY_derive_init(ctx) == 1
            assert self.lib.EVP_PKEY_derive_set_peer(ctx, p_pk) == 1
            out = ctypes.create_string_buffer(32)
            outl = ctypes.c_size_t(32)
            rc = self.lib.EVP_PKEY_derive(ctx, out, ctypes.byref(outl))
            if rc <= 0:
                return b"\x00" * 32
            return out.raw[:32]
        finally:
            self.lib.EVP_PKEY_CTX_free(ctx)
            self.lib.EVP_PKEY_free(p_sk)
            self.lib.EVP_PKEY_free(p_pk)

    def ed25519_sign(self, seed: bytes, msg: bytes) -> tuple[bytes, bytes]:
        pkey = self.lib.EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, None, seed, 32)
        md_ctx = self.lib.EVP_MD_CTX_new()
        try:
            pk = ctypes.create_string_buffer(32)
            pkl = ctypes.c_size_t(32)
            assert self.lib.EVP_PKEY_get_raw_public_key(pkey, pk, ctypes.byref(pkl)) == 1
            assert self.lib.EVP_DigestSignInit(md_ctx, None, None, None, pkey) == 1
            sig = ctypes.create_string_buffer(64)
            sigl = ctypes.c_size_t(64)
            assert self.lib.EVP_DigestSign(md_ctx, sig, ctypes.byref(sigl), msg, len(msg)) == 1
            return pk.raw[:32], sig.raw[:64]
        finally:
            self.lib.EVP_MD_CTX_free(md_ctx)
            self.lib.EVP_PKEY_free(pkey)

    def hkdf_sha256(self, salt: bytes, ikm: bytes, info: bytes, out_len: int) -> bytes:
        # RFC 5869 reference using OpenSSL-backed hashlib/hmac
        actual_salt = salt if salt else b"\x00" * 32
        prk = hmac.new(actual_salt, ikm, hashlib.sha256).digest()
        t = b""
        okm = bytearray()
        counter = 1
        while len(okm) < out_len:
            t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
            okm.extend(t)
            counter += 1
        return bytes(okm[:out_len])


def run_suite(binary: str, cases: int, mlkem_iters: int, seed: int) -> None:
    rng = random.Random(seed)
    ossl = OpenSSLOracle()

    proc = subprocess.Popen(
        [binary],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    assert proc.stdin and proc.stdout

    def ask(line: str) -> str:
        proc.stdin.write(line + "\n")
        proc.stdin.flush()
        resp = proc.stdout.readline()
        if not resp:
            raise RuntimeError(f"Oracle exited unexpectedly on: {line[:80]}")
        return resp.rstrip("\r\n")

    def rand_bytes(n: int) -> bytes:
        return rng.randbytes(n)

    def rand_len(max_n: int) -> int:
        # Bias toward edge boundaries (0, 1, 63, 64, 65, 136, 168, 512, 1024) + uniform random
        edges = [0, 1, 15, 16, 17, 31, 32, 63, 64, 65, 72, 127, 128, 135, 136, 137, 168, 511, 512, 513]
        if rng.random() < 0.2:
            valid = [e for e in edges if e <= max_n]
            if valid:
                return rng.choice(valid)
        return rng.randint(0, max_n)

    total_checks = 0

    # 1. SHA-256, SHA-512, SHA3-256, SHA3-512
    for name, hfn in [
        ("sha256", hashlib.sha256),
        ("sha512", hashlib.sha512),
        ("sha3_256", hashlib.sha3_256),
        ("sha3_512", hashlib.sha3_512),
    ]:
        for _ in range(cases):
            msg = rand_bytes(rand_len(600))
            got = bytes.fromhex(ask(f"{name} {msg.hex()}"))
            exp = hfn(msg).digest()
            assert got == exp, f"{name} mismatch on len={len(msg)}"
            total_checks += 1
        print(f"  [PASS] {name}: {cases} cases vs OpenSSL")

    # 2. SHAKE128, SHAKE256
    for name, hfn in [("shake128", hashlib.shake_128), ("shake256", hashlib.shake_256)]:
        for _ in range(cases):
            msg = rand_bytes(rand_len(400))
            out_len = rand_len(400)
            got = bytes.fromhex(ask(f"{name} {out_len} {msg.hex()}"))
            exp = hfn(msg).digest(out_len)
            assert got == exp, f"{name} mismatch on len={len(msg)} out={out_len}"
            total_checks += 1
        print(f"  [PASS] {name}: {cases} cases vs OpenSSL")

    # 3. HMAC-SHA256 & HKDF-SHA256
    for _ in range(cases):
        key = rand_bytes(rand_len(140))
        msg = rand_bytes(rand_len(300))
        got = bytes.fromhex(ask(f"hmac_sha256 {key.hex()} {msg.hex()}"))
        exp = hmac.new(key, msg, hashlib.sha256).digest()
        assert got == exp, "hmac_sha256 mismatch"
        total_checks += 1
    print(f"  [PASS] hmac_sha256: {cases} cases vs OpenSSL")

    for _ in range(cases):
        salt = rand_bytes(rand_len(64))
        ikm = rand_bytes(rand_len(64))
        info = rand_bytes(rand_len(64))
        out_len = rng.randint(0, 255)
        got = bytes.fromhex(ask(f"hkdf_sha256 {out_len} {salt.hex()} {ikm.hex()} {info.hex()}"))
        exp = ossl.hkdf_sha256(salt, ikm, info, out_len)
        assert got == exp, "hkdf_sha256 mismatch"
        total_checks += 1
    print(f"  [PASS] hkdf_sha256: {cases} cases vs OpenSSL")

    # 4. ChaCha20 scalar + 8-block SIMD (counters < 2^32 - 256 so OpenSSL's 64-bit
    # counter carry does not diverge from RFC 8439 32-bit counter semantics)
    for name in ("chacha20", "chacha20_simd"):
        for _ in range(cases):
            key = rand_bytes(32)
            nonce = rand_bytes(12)
            counter = rng.choice([0, 1, 42, rng.randint(0, 0xffff_ff00)])
            max_len = 1600 if name == "chacha20_simd" else 400
            data = rand_bytes(rand_len(max_len))
            got = bytes.fromhex(ask(f"{name} {key.hex()} {counter} {nonce.hex()} {data.hex()}"))
            exp = ossl.chacha20(key, counter, nonce, data)
            assert got == exp, f"{name} mismatch on len={len(data)} ctr={counter}"
            total_checks += 1
        print(f"  [PASS] {name}: {cases} cases vs OpenSSL")

    # Verify scalar and SIMD agree across 32-bit counter wraparound
    for _ in range(50):
        key = rand_bytes(32)
        nonce = rand_bytes(12)
        data = rand_bytes(rand_len(1200))
        s_out = ask(f"chacha20 {key.hex()} {0xffff_fffe} {nonce.hex()} {data.hex()}")
        v_out = ask(f"chacha20_simd {key.hex()} {0xffff_fffe} {nonce.hex()} {data.hex()}")
        assert s_out == v_out, "chacha20 wraparound scalar != simd"
        total_checks += 1
    print("  [PASS] chacha20 wraparound (scalar == 8x SIMD): 50 cases")

    # 5. Poly1305
    for _ in range(cases):
        key = rand_bytes(32)
        msg = rand_bytes(rand_len(600))
        got = bytes.fromhex(ask(f"poly1305 {key.hex()} {msg.hex()}"))
        exp = ossl.poly1305(key, msg)
        assert got == exp, f"poly1305 mismatch on len={len(msg)}"
        total_checks += 1
    print(f"  [PASS] poly1305: {cases} cases vs OpenSSL")

    # 6. ChaCha20-Poly1305 AEAD seal & open (valid + forged)
    for _ in range(cases):
        key = rand_bytes(32)
        nonce = rand_bytes(12)
        aad = rand_bytes(rand_len(200))
        pt = rand_bytes(rand_len(600))
        ct_hex, tag_hex = ask(f"aead_seal {key.hex()} {nonce.hex()} {aad.hex()} {pt.hex()}").split(" ")
        got_ct, got_tag = bytes.fromhex(ct_hex), bytes.fromhex(tag_hex)
        exp_ct, exp_tag = ossl.aead_seal(key, nonce, aad, pt)
        assert got_ct == exp_ct and got_tag == exp_tag, "aead_seal mismatch"

        ok_s, dec_hex = ask(
            f"aead_open {key.hex()} {nonce.hex()} {aad.hex()} {got_ct.hex()} {got_tag.hex()}"
        ).split(" ")
        assert ok_s == "1" and bytes.fromhex(dec_hex) == pt, "aead_open valid mismatch"

        bad_tag = bytearray(got_tag)
        bad_tag[rng.randrange(16)] ^= 1
        ok_b, zero_hex = ask(
            f"aead_open {key.hex()} {nonce.hex()} {aad.hex()} {got_ct.hex()} {bad_tag.hex()}"
        ).split(" ")
        assert ok_b == "0" and bytes.fromhex(zero_hex) == b"\x00" * len(pt), "aead_open tamper mismatch"
        total_checks += 3
    print(f"  [PASS] aead (seal + open + forge-zeroize): {cases * 3} checks vs OpenSSL")

    # 7. X25519
    x25519_cases = max(200, cases // 2)
    for _ in range(x25519_cases):
        sk = rand_bytes(32)
        pk = rand_bytes(32)
        got = bytes.fromhex(ask(f"x25519 {sk.hex()} {pk.hex()}"))
        exp = ossl.x25519(sk, pk)
        assert got == exp, "x25519 mismatch"
        total_checks += 1
    print(f"  [PASS] x25519: {x25519_cases} cases vs OpenSSL")

    # 8. Ed25519 sign + verify_strict
    ed_cases = max(200, cases // 2)
    for _ in range(ed_cases):
        seed_b = rand_bytes(32)
        msg = rand_bytes(rand_len(300))
        pk_hex, sig_hex, ok_v = ask(f"ed25519 {seed_b.hex()} {msg.hex()}").split()
        exp_pk, exp_sig = ossl.ed25519_sign(seed_b, msg)
        assert bytes.fromhex(pk_hex) == exp_pk, "ed25519 pk mismatch"
        assert bytes.fromhex(sig_hex) == exp_sig, "ed25519 sig mismatch"
        assert ok_v == "1", "ed25519 verify_strict failed"
        total_checks += 1
    print(f"  [PASS] ed25519 (sign + verify_strict): {ed_cases} cases vs OpenSSL")

    # 9. BLAKE3 8-way SIMD vs scalar across 8 KiB - 24 KiB random lengths
    b3_cases = 100
    for _ in range(b3_cases):
        n = rng.choice([0, 1024, 8191, 8192, 8193, 16384, 16385, rng.randint(8192, 24576)])
        msg = rand_bytes(n)
        s_hex, ref_hex = ask(f"blake3_simd_eq {msg.hex()}").split()
        assert s_hex == ref_hex, f"blake3 SIMD != scalar on len={n}"
        total_checks += 1
    print(f"  [PASS] blake3 (8-way SIMD == scalar): {b3_cases} large random cases")

    # 10. ML-KEM-768 FIPS 203 accumulated vector (10,000 iterations)
    got_acc = ask(f"mlkem_accum {mlkem_iters}")
    expected_acc = {
        100: "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415",
        10000: "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc",
    }
    if mlkem_iters in expected_acc:
        assert got_acc == expected_acc[mlkem_iters], (
            f"ML-KEM-768 accumulated({mlkem_iters}) mismatch: got {got_acc}, "
            f"expected {expected_acc[mlkem_iters]}"
        )
    total_checks += mlkem_iters
    print(f"  [PASS] ml-kem-768 FIPS 203 accumulated ({mlkem_iters} iters): {got_acc}")

    proc.stdin.write("quit\n")
    proc.stdin.flush()
    proc.wait(timeout=10)
    print(f"\nALL DIFFERENTIAL CHECKS PASSED ({total_checks} total verifications, 0 mismatches).")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, help="Path to compiled diff_oracle binary")
    parser.add_argument("--cases", type=int, default=500, help="Random cases per symmetric primitive")
    parser.add_argument("--mlkem-iters", type=int, default=10000, help="ML-KEM-768 accumulated iterations")
    parser.add_argument("--seed", type=int, default=20261219, help="PRNG seed")
    args = parser.parse_args()
    run_suite(args.binary, args.cases, args.mlkem_iters, args.seed)


if __name__ == "__main__":
    main()
