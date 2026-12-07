import hmac as stdhmac
import hashlib
import os
import random

import pytest

from itp.hashing import Crypto, constant_time_equal
from itp.merkle import leaf_hash, merkle_proof, merkle_root, node_hash, verify_proof

IMPLS = ["own", "lib"]


@pytest.mark.parametrize("impl", IMPLS)
def test_t2_1_rfc4231_case2(impl):
    out = Crypto(impl).hmac(b"Jefe", b"what do ya want for nothing?")
    assert out.hex() == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


@pytest.mark.parametrize("impl", IMPLS)
def test_t2_2_t2_3_hmac_differential_long_keys(impl):
    rnd = random.Random(4)
    c = Crypto(impl)
    for klen in (0, 1, 20, 63, 64, 65, 131, 200):
        key = rnd.randbytes(klen)
        msg = rnd.randbytes(rnd.randint(0, 300))
        assert c.hmac(key, msg) == stdhmac.new(key, msg, hashlib.sha256).digest()


@pytest.mark.parametrize("impl", IMPLS)
def test_t2_4_t2_5_rfc5869_case1(impl):
    c = Crypto(impl)
    ikm, salt, info = bytes([0x0B] * 22), bytes(range(13)), bytes(range(0xF0, 0xFA))
    prk = c.hkdf_extract(salt, ikm)
    assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    okm = c.hkdf_expand(prk, info, 42)
    assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                         "34007208d5b887185865")


def ref_hkdf(salt, ikm, info, n):
    prk = stdhmac.new(salt or b"\0" * 32, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = stdhmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


@pytest.mark.parametrize("impl", IMPLS)
def test_t2_6_hkdf_long_and_empty_salt(impl):
    c = Crypto(impl)
    rnd = random.Random(5)
    for salt in (b"", rnd.randbytes(80)):
        ikm, info = rnd.randbytes(80), rnd.randbytes(80)
        prk = c.hkdf_extract(salt, ikm)
        assert c.hkdf_expand(prk, info, 82) == ref_hkdf(salt, ikm, info, 82)


def test_constant_time_equal_semantics():
    assert constant_time_equal(b"abc", b"abc")
    assert not constant_time_equal(b"abc", b"abd")
    assert not constant_time_equal(b"abc", b"ab")


@pytest.mark.parametrize("impl", IMPLS)
def test_merkle_proofs_all_sizes(impl):
    c = Crypto(impl)
    for n in range(1, 40):
        blocks = [bytes([i]) * (i + 1) for i in range(n)]
        leaves = [leaf_hash(c, b) for b in blocks]
        root = merkle_root(c, leaves)
        for i in range(n):
            proof = merkle_proof(c, leaves, i)
            assert verify_proof(c, leaves[i], i, n, proof, root)
            if n > 1:
                assert not verify_proof(c, leaves[(i + 1) % n], i, n, proof, root) or leaves[(i + 1) % n] == leaves[i]


def test_merkle_proof_length_and_domain_separation():
    c = Crypto("lib")
    leaves = [leaf_hash(c, bytes([i])) for i in range(16384 // 64)]
    assert len(merkle_proof(c, leaves, 7)) == 8
    # węzeł wewnętrzny przedstawiony jako blok-liść nie daje tego samego korzenia (Z13)
    l0, l1 = leaves[0], leaves[1]
    assert node_hash(c, l0, l1) != leaf_hash(c, l0 + l1)
    assert merkle_root(c, []) == hashlib.sha256(b"").digest()
