"""P-521 Schnorr for surge-pqnet: 66-byte keys in OP_CHECKSIG, key_version 4 (our encoding, not a BIP).

BIP340 carried over to NIST P-521 with SHA-512: 66-byte x-only keys with even y,
132-byte signatures r || s, challenge e = int(tagged_sha512("P521Schnorr/challenge",
r || P || m)) mod n. The node's verifier is rbitcoin `p521schnorr.rs`; this file is
written from the curve parameters, not from that code, so each checks the other.

Nonces: a 512-bit hash reduced mod n (about 2^521) would leave the top 9 bits of
every nonce zero, which leaks the key from a few dozen signatures (CVE-2024-31497,
PuTTY). The nonce here is 1024 hash bits mod n, so the bias is about 2^-500.
"""
import hashlib, secrets

P = 2**521 - 1
N = 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
A = P - 3
B = 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00
G = (0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
     0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650)
L = 66  # bytes of a field element, a scalar, an x-only key

def on_curve(pt): return pt is None or (pt[1] ** 2 - pt[0] ** 3 - A * pt[0] - B) % P == 0

# Jacobian coordinates (X, Y, Z): one inversion per scalar multiplication.
def _jdbl(p):
    X, Y, Z = p
    if Y == 0: return (0, 1, 0)
    d = 3 * (X - Z * Z) * (X + Z * Z) % P            # a = -3
    y2 = Y * Y % P; s = 4 * X * y2 % P
    X3 = (d * d - 2 * s) % P
    return (X3, (d * (s - X3) - 8 * y2 * y2) % P, 2 * Y * Z % P)
def _jadd(p, q):
    if p[2] == 0: return q
    if q[2] == 0: return p
    z1, z2 = p[2] * p[2] % P, q[2] * q[2] % P
    u1, u2 = p[0] * z2 % P, q[0] * z1 % P
    s1, s2 = p[1] * z2 * q[2] % P, q[1] * z1 * p[2] % P
    if u1 == u2: return _jdbl(p) if s1 == s2 else (0, 1, 0)
    h, r = (u2 - u1) % P, (s2 - s1) % P
    h2 = h * h % P; h3 = h * h2 % P
    X3 = (r * r - h3 - 2 * u1 * h2) % P
    return (X3, (r * (u1 * h2 - X3) - s1 * h3) % P, h * p[2] * q[2] % P)
def _aff(j):
    if j[2] == 0: return None
    zi = pow(j[2], P - 2, P)
    return (j[0] * zi * zi % P, j[1] * zi * zi * zi % P)
def mul(pt, k):
    r, q = (0, 1, 0), (pt[0], pt[1], 1)
    while k:
        if k & 1: r = _jadd(r, q)
        q = _jdbl(q); k >>= 1
    return _aff(r)
def add(p, q):
    if p is None: return q
    if q is None: return p
    return _aff(_jadd((p[0], p[1], 1), (q[0], q[1], 1)))
def neg(p): return None if p is None else (p[0], (-p[1]) % P)

def lift_x(xb):
    if len(xb) != L: return None
    x = int.from_bytes(xb, "big")
    if x >= P: return None
    y2 = (x ** 3 + A * x + B) % P
    y = pow(y2, (P + 1) // 4, P)                     # P = 3 mod 4
    if y * y % P != y2: return None
    return (x, y if y % 2 == 0 else P - y)

def tagged(tag, *parts):
    t = hashlib.sha512(tag.encode()).digest()
    return hashlib.sha512(t + t + b"".join(parts)).digest()

def challenge(r, pk, msg): return int.from_bytes(tagged("P521Schnorr/challenge", r, pk, msg), "big") % N

def keygen():
    return secrets.randbelow(N - 1) + 1
def xonly(sk): return mul(G, sk)[0].to_bytes(L, "big")

def sign(msg, sk, aux=None):
    aux = secrets.token_bytes(64) if aux is None else aux
    pt = mul(G, sk); d = sk if pt[1] % 2 == 0 else N - sk
    pk = pt[0].to_bytes(L, "big"); db = d.to_bytes(L, "big")
    wide = tagged("P521Schnorr/nonce", b"\x00", db, pk, msg, aux) + tagged("P521Schnorr/nonce", b"\x01", db, pk, msg, aux)
    k0 = int.from_bytes(wide, "big") % N
    assert k0 != 0
    R = mul(G, k0); k = k0 if R[1] % 2 == 0 else N - k0
    r = R[0].to_bytes(L, "big")
    sig = r + ((k + challenge(r, pk, msg) * d) % N).to_bytes(L, "big")
    assert verify(pk, msg, sig)
    return sig

def verify(pk, msg, sig):
    if len(pk) != L or len(sig) != 2 * L: return False
    Pt = lift_x(pk)
    if Pt is None: return False
    r, s = int.from_bytes(sig[:L], "big"), int.from_bytes(sig[L:], "big")
    if r >= P or s >= N: return False
    R = add(mul(G, s), neg(mul(Pt, challenge(sig[:L], pk, msg))))
    return R is not None and R[1] % 2 == 0 and R[0] == r

def _selftest():
    assert on_curve(G) and mul(G, N) is None and mul(G, N - 1) == neg(G)
    for _ in range(4):
        sk = keygen(); m = secrets.token_bytes(32); s = sign(m, sk)
        assert verify(xonly(sk), m, s)
        assert not verify(xonly(sk), m, s[:-1] + bytes([s[-1] ^ 1]))
        assert not verify(xonly(sk), secrets.token_bytes(32), s)

if __name__ == "__main__":
    _selftest(); print("p521 self-test ok")
