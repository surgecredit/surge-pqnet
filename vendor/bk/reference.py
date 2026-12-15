#!/usr/bin/env python3
"""Reference implementation: bk383 / bk511 curves and Schnorr signatures.

WARNING: Pure Python, variable-time, for specification and test vectors only.
Do not use with real secret keys.
"""

import hashlib
from dataclasses import dataclass
from typing import Optional, Tuple


@dataclass(frozen=True)
class Curve:
    name: str
    bits: int  # bit length of p and n
    size: int  # serialized byte length of field elements, scalars, points
    p: int
    b: int
    n: int
    gx: int
    gy: int
    beta: int
    lam: int


BK383 = Curve(
    name="BK383",
    bits=383,
    size=48,
    p=2**383 - 1694677,
    b=14,
    n=0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE9D3C5F38208F2DE0D5B2DC052A6530781D50115218DA2B2B,
    gx=0x3,
    gy=0x5D03D637B109E79873CC7854ABD9D351FBCB19B042897D1F8837103E47E5DB40163CEA4797FDE52CFE623D25F0A29458,
    beta=0x2FC3BFAC54427934DF2D3FC5284614A5649F8BF7E95AB7EF046E45EAE2DBDEFDAEFB72C3D76297DF33551ABD4CC70FFF,
    lam=0x5FF2A46A591F6F99F566DD53FC649FFE6FB1A9B63923AA0B9B5BF40A2788E7335FED8AC4D8809461F81F22E3D7172EB1,
)

BK511 = Curve(
    name="BK511",
    bits=511,
    size=64,
    p=2**511 - 66464101,
    b=3,
    n=0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6A919040BBFBD74532BAB8D8FB6D004D5407C095A8D60DB430FABBBA5BBD6C69,
    gx=0x1,
    gy=0x2,
    beta=0x392F67A18414FA9C6B3F7E3B2567932EC1E3F5B4D86058DB182DCD2C4A984E46D4A261A0B077A6C5806BEE54D32C57204CFDF61A9716A2947CC42B41E670C85D,
    lam=0x5ECF812E229F6D12699BA6127FF94BB7678EE749DD2132807812632105C7957DFBA964CCF900E480E25195E574A5F08AEAAB1B67E6A1218335D92307EAD1B890,
)

CURVES = (BK383, BK511)

Point = Optional[Tuple[int, int]]  # None is the point at infinity


# --- Group arithmetic (affine, variable-time) ---------------------------------

def is_on_curve(C: Curve, P: Point) -> bool:
    if P is None:
        return True
    x, y = P
    return 0 <= x < C.p and 0 <= y < C.p and (y * y - x * x * x - C.b) % C.p == 0


def point_add(C: Curve, P1: Point, P2: Point) -> Point:
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    x1, y1 = P1
    x2, y2 = P2
    if x1 == x2 and (y1 + y2) % C.p == 0:
        return None
    if P1 == P2:
        lam = 3 * x1 * x1 * pow(2 * y1, C.p - 2, C.p) % C.p
    else:
        lam = (y2 - y1) * pow(x2 - x1, C.p - 2, C.p) % C.p
    x3 = (lam * lam - x1 - x2) % C.p
    return (x3, (lam * (x1 - x3) - y1) % C.p)


def point_mul(C: Curve, P: Point, k: int) -> Point:
    R = None
    for i in reversed(range(k.bit_length())):
        R = point_add(C, R, R)
        if (k >> i) & 1:
            R = point_add(C, R, P)
    return R


def G(C: Curve) -> Point:
    return (C.gx, C.gy)


# --- Serialization -------------------------------------------------------------

def bytes_from_int(C: Curve, x: int) -> bytes:
    return x.to_bytes(C.size, "big")


def int_from_bytes(b: bytes) -> int:
    return int.from_bytes(b, "big")


def encode_point(C: Curve, P: Point) -> bytes:
    """x-coordinate, big-endian, with the y parity in the top bit of the first byte."""
    assert P is not None
    x, y = P
    return bytes_from_int(C, x | ((y & 1) << (8 * C.size - 1)))


def decode_point(C: Curve, b: bytes) -> Point:
    """Returns None (failure) for any encoding that is not a valid curve point."""
    if len(b) != C.size:
        return None
    v = int_from_bytes(b)
    parity = v >> (8 * C.size - 1)
    x = v & ((1 << (8 * C.size - 1)) - 1)
    if x >= C.p:
        return None
    c = (pow(x, 3, C.p) + C.b) % C.p
    y = pow(c, (C.p + 1) // 4, C.p)  # p = 3 mod 4
    if y * y % C.p != c:
        return None
    if (y & 1) != parity:
        y = C.p - y
    return (x, y)


# --- Hashing -------------------------------------------------------------------

def tagged_hash(tag: str, msg: bytes) -> bytes:
    """BIP340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || msg)."""
    tag_hash = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def hash_wide(C: Curve, tag: str, msg: bytes) -> bytes:
    """First L bytes of tagged_hash(name/tag/0, msg) || tagged_hash(name/tag/1, msg).

    The two halves are independent tagged hashes of the full input. bk383 truncates
    the 64-byte concatenation to 48 bytes; bk511 keeps all 64.
    """
    h0 = tagged_hash(f"{C.name}/{tag}/0", msg)
    h1 = tagged_hash(f"{C.name}/{tag}/1", msg)
    return (h0 + h1)[: C.size]


def hash_to_scalar(C: Curve, tag: str, msg: bytes) -> int:
    """L bytes of hash_wide, top bit masked to bitlen(n) bits, reduced mod n.

    n is within 2^193 (bk383) / 2^256 (bk511) of 2^bits, so the reduction bias is
    below 2^-190 / 2^-255.
    """
    v = int_from_bytes(hash_wide(C, tag, msg))
    return (v & ((1 << C.bits) - 1)) % C.n


def challenge(C: Curve, r: bytes, pk: bytes, msg: bytes) -> int:
    return hash_to_scalar(C, "challenge", r + pk + msg)


# --- Keys and signatures -------------------------------------------------------

def pubkey_gen(C: Curve, seckey: bytes) -> bytes:
    d = int_from_bytes(seckey)
    if len(seckey) != C.size or not (1 <= d <= C.n - 1):
        raise ValueError("secret key out of range")
    return encode_point(C, point_mul(C, G(C), d))


def sign(C: Curve, msg: bytes, seckey: bytes, aux_rand: bytes) -> bytes:
    d = int_from_bytes(seckey)
    if len(seckey) != C.size or not (1 <= d <= C.n - 1):
        raise ValueError("secret key out of range")
    if len(aux_rand) != 32:
        raise ValueError("aux_rand must be 32 bytes")
    P = point_mul(C, G(C), d)
    pk = encode_point(C, P)
    mask = hash_wide(C, "aux", aux_rand)
    t = bytes(a ^ b for a, b in zip(seckey, mask))
    k = hash_to_scalar(C, "nonce", t + pk + msg)
    if k == 0:
        raise RuntimeError("nonce is zero")
    R = point_mul(C, G(C), k)
    r = encode_point(C, R)
    e = challenge(C, r, pk, msg)
    sig = r + bytes_from_int(C, (k + e * d) % C.n)
    assert verify(C, msg, pk, sig)
    return sig


def verify(C: Curve, msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    if len(pubkey) != C.size or len(sig) != 2 * C.size:
        return False
    P = decode_point(C, pubkey)
    if P is None:
        return False
    r = sig[: C.size]
    if decode_point(C, r) is None:
        return False
    s = int_from_bytes(sig[C.size :])
    if s >= C.n:
        return False
    e = challenge(C, r, pubkey, msg)
    R = point_add(C, point_mul(C, G(C), s), point_mul(C, P, C.n - e))
    if R is None:
        return False
    return encode_point(C, R) == r


def batch_verify(C: Curve, items, rng=None) -> bool:
    """items: list of (pubkey, msg, sig). rng(n) returns an int in [1, n-1]."""
    import secrets
    rng = rng or (lambda n: 1 + secrets.randbelow(n - 1))
    lhs = 0
    rhs = None
    for i, (pubkey, msg, sig) in enumerate(items):
        if len(pubkey) != C.size or len(sig) != 2 * C.size:
            return False
        P = decode_point(C, pubkey)
        R = decode_point(C, sig[: C.size])
        s = int_from_bytes(sig[C.size :])
        if P is None or R is None or s >= C.n:
            return False
        e = challenge(C, sig[: C.size], pubkey, msg)
        a = 1 if i == 0 else rng(C.n)
        lhs = (lhs + a * s) % C.n
        rhs = point_add(C, rhs, point_add(C, point_mul(C, R, a), point_mul(C, P, a * e % C.n)))
    return point_mul(C, G(C), lhs) == rhs


# --- Parameter self-checks -----------------------------------------------------

def check_curve(C: Curve) -> None:
    p, n = C.p, C.n
    assert p.bit_length() == C.bits and n.bit_length() == C.bits
    assert p % 12 == 7, "p = 7 mod 12"
    assert n < p and 2**256 < n
    assert is_on_curve(C, G(C))
    assert C.gy % 2 == 0, "G has even y"
    # G is the point with the smallest x >= 1 on the curve.
    for x in range(1, C.gx):
        c = (pow(x, 3, p) + C.b) % p
        assert pow(c, (p - 1) // 2, p) != 1
    assert point_mul(C, G(C), n) is None, "n * G = infinity"
    assert pow(C.beta, 3, p) == 1 and C.beta != 1
    assert pow(C.lam, 3, n) == 1 and C.lam != 1
    assert point_mul(C, G(C), C.lam) == (C.beta * C.gx % p, C.gy), "GLV endomorphism"
    # Encoding leaves exactly one spare top bit.
    assert 8 * C.size - C.bits == 1


if __name__ == "__main__":
    for C in CURVES:
        check_curve(C)
        print(f"{C.name}: parameters check out")
