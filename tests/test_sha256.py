import hashlib
import os
import random
import statistics

import pytest

from itp import sha256 as S

VECTORS = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
]


@pytest.mark.parametrize("msg,hexd", VECTORS)
def test_t1_1_vectors(msg, hexd):
    assert S.sha256(msg).hex() == hexd


def test_t1_1_million_a():
    h = S.SHA256()
    for _ in range(1000):
        h.update(b"a" * 1000)
    assert h.finalize().hex() == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"


@pytest.mark.parametrize("n", [0, 1, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129])
def test_t1_4_padding_edges(n):
    data = bytes(range(256)) * 2
    assert S.sha256(data[:n]) == hashlib.sha256(data[:n]).digest()


def test_t1_5_differential():
    rnd = random.Random(1)
    for _ in range(300):
        m = rnd.randbytes(rnd.randint(0, 2000))
        assert S.sha256(m) == hashlib.sha256(m).digest()


def test_t1_6_split_independence():
    rnd = random.Random(2)
    m = rnd.randbytes(5000)
    for _ in range(20):
        h = S.SHA256()
        i = 0
        while i < len(m):
            j = i + rnd.randint(0, 300)
            h.update(m[i:j])
            i = j
        assert h.finalize() == hashlib.sha256(m).digest()


def test_t1_7_constants_generated():
    h, k = S.generate_constants()
    assert h == S.H0 and k == S.K


def test_t1_8_avalanche():
    rnd = random.Random(3)
    dists = []
    for _ in range(300):
        m = bytearray(rnd.randbytes(64))
        a = S.sha256(bytes(m))
        bit = rnd.randrange(512)
        m[bit // 8] ^= 1 << (bit % 8)
        b = S.sha256(bytes(m))
        dists.append(bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1"))
    assert abs(statistics.mean(dists) - 128) < 3


def test_copy_and_finalize_once():
    h = S.SHA256(b"ab")
    c = h.copy()
    h.update(b"c")
    assert h.finalize() == hashlib.sha256(b"abc").digest()
    c.update(b"x")
    assert c.finalize() == hashlib.sha256(b"abx").digest()
    with pytest.raises(ValueError):
        h.update(b"z")


def test_from_state_requires_block_multiple():
    with pytest.raises(ValueError):
        S.SHA256.from_state([0] * 8, 10)
