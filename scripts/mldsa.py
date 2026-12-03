"""ML-DSA-87 signature verification (FIPS 204), standard library only.

Verification only: it uses no secret, so it does not need to run in constant time. Used by
sign.py to check every signature the signing key returns before anything is published.

    verify(pk, message, signature, ctx)   pure ML-DSA.Verify (FIPS 204 Algorithm 3); ctx is
                                          required (b"" for the empty context)
    verify_mu(pk, mu, signature)          ML-DSA.Verify_internal (Algorithm 8) from mu
    external_mu(pk, message, ctx)         the 64-byte mu of FIPS 204 Algorithm 2 line 10 /
                                          Algorithm 7 line 6, for a signer that takes mu

Every malformed input (lengths, hint encoding, z out of range) makes verification return False.
"""

import hashlib

Q = 8380417
N = 256
D = 13
K, L = 8, 7
TAU = 60
LAMBDA = 256
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
BETA = TAU * 2  # tau * eta
OMEGA = 75
CTILDE_BYTES = LAMBDA // 4
PUBLIC_KEY_BYTES = 32 + 32 * K * 10  # 2592
SIGNATURE_BYTES = CTILDE_BYTES + L * 32 * 20 + OMEGA + K  # 4627


def _brv8(x):
    return int(f"{x:08b}"[::-1], 2)


ZETAS = [pow(1753, _brv8(i), Q) for i in range(N)]
N_INV = pow(N, -1, Q)


def _shake256(data, n):
    return hashlib.shake_256(data).digest(n)


class _Stream:
    """Squeeze bytes from SHAKE incrementally (hashlib only offers digest(n))."""

    def __init__(self, fn, seed, chunk):
        self.fn, self.seed, self.size, self.pos = fn, seed, chunk, 0
        self.buf = fn(seed).digest(chunk)

    def read(self, n):
        while self.pos + n > len(self.buf):
            self.size *= 2
            self.buf = self.fn(self.seed).digest(self.size)
        out = self.buf[self.pos:self.pos + n]
        self.pos += n
        return out


def _ntt(a):
    w = list(a)
    m, length = 0, 128
    while length >= 1:
        start = 0
        while start < N:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length //= 2
    return w


def _intt(w):
    a = list(w)
    m, length = N, 1
    while length < N:
        start = 0
        while start < N:
            m -= 1
            z = Q - ZETAS[m]
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (t - a[j + length]) * z % Q
            start += 2 * length
        length *= 2
    return [x * N_INV % Q for x in a]


def _unpack(data, bits):
    """Little-endian bit unpacking of 256 coefficients of `bits` bits each."""
    v = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(v >> (bits * i)) & mask for i in range(N)]


def _pack(coeffs, bits):
    v = 0
    for i, c in enumerate(coeffs):
        v |= c << (bits * i)
    return v.to_bytes(N * bits // 8, "little")


def _rej_ntt_poly(seed):
    s = _Stream(hashlib.shake_128, seed, 168 * 5)
    out = []
    while len(out) < N:
        b0, b1, b2 = s.read(3)
        z = ((b2 & 0x7F) << 16) | (b1 << 8) | b0
        if z < Q:
            out.append(z)
    return out


def _sample_in_ball(seed):
    s = _Stream(hashlib.shake_256, seed, 136 * 2)
    h = int.from_bytes(s.read(8), "little")
    c = [0] * N
    for i in range(N - TAU, N):
        while True:
            j = s.read(1)[0]
            if j <= i:
                break
        c[i] = c[j]
        c[j] = Q - 1 if (h >> (i + TAU - N)) & 1 else 1
    return c


def _decompose(r):
    r = r % Q
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * GAMMA2), r0


def _use_hint(hint, r):
    m = (Q - 1) // (2 * GAMMA2)
    r1, r0 = _decompose(r)
    if hint:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


def _hints(y):
    """HintBitUnpack (FIPS 204 Algorithm 21); None if malformed."""
    h = [[0] * N for _ in range(K)]
    index = 0
    for i in range(K):
        end = y[OMEGA + i]
        if end < index or end > OMEGA:
            return None
        first = index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    if any(y[index:OMEGA]):
        return None
    return h


def _m_prime(message, ctx):
    if len(ctx) > 255:
        raise ValueError("context longer than 255 bytes")
    return bytes([0, len(ctx)]) + ctx + message


def external_mu(pk, message, ctx):
    if len(pk) != PUBLIC_KEY_BYTES:
        raise ValueError("not an ML-DSA-87 public key")
    tr = _shake256(pk, 64)
    return _shake256(tr + _m_prime(message, ctx), 64)


def decode_signature(sig):
    """sigDecode (FIPS 204 Algorithm 27) plus the norm check of Algorithm 8 line 13:
    (c_tilde, z, h), or None if the length, the hint encoding or the range of z is invalid."""
    if len(sig) != SIGNATURE_BYTES:
        return None
    c_tilde = sig[:CTILDE_BYTES]
    off = CTILDE_BYTES
    z = []
    for _ in range(L):
        z.append([GAMMA1 - x for x in _unpack(sig[off:off + 640], 20)])
        off += 640
    h = _hints(sig[off:])
    if h is None:
        return None
    if max(abs(x) for p in z for x in p) >= GAMMA1 - BETA:
        return None
    return c_tilde, z, h


def verify(pk, message, sig, ctx):
    """True only if `sig` is a valid ML-DSA-87 signature of `message` under `ctx`."""
    if len(pk) != PUBLIC_KEY_BYTES or len(ctx) > 255:
        return False
    return verify_mu(pk, external_mu(pk, message, ctx), sig)


def verify_mu(pk, mu, sig):
    """ML-DSA.Verify_internal from the 64-byte mu: True only for a valid signature."""
    if len(pk) != PUBLIC_KEY_BYTES or len(mu) != 64:
        return False
    decoded = decode_signature(sig)
    if decoded is None:
        return False
    c_tilde, z, h = decoded
    rho = pk[:32]
    t1 = [_unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(K)]
    c_hat = _ntt([x % Q for x in _sample_in_ball(c_tilde)])
    z_hat = [_ntt([x % Q for x in p]) for p in z]
    w1 = b""
    for r in range(K):
        t1_hat = _ntt([(x << D) % Q for x in t1[r]])
        acc = [(-c_hat[i] * t1_hat[i]) % Q for i in range(N)]
        for s in range(L):
            a_hat = _rej_ntt_poly(rho + bytes([s, r]))
            zs = z_hat[s]
            acc = [(acc[i] + a_hat[i] * zs[i]) % Q for i in range(N)]
        w_approx = _intt(acc)
        w1 += _pack([_use_hint(h[r][i], w_approx[i]) for i in range(N)], 4)
    return _shake256(mu + w1, CTILDE_BYTES) == c_tilde
