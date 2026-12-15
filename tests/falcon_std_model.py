"""Model of plutus-falcon's standard verifier (standard/falcon512_standard.flat.hex, the improve.blue
plutus-falcon-512 record cardanobikes-greedy-20261215), which v5 wraps. It takes Falcon's standard
encodings: the 897-byte public key (0x09, then 512 values of 14 bits, big-endian) and the 666-byte
padded signature (0x39, the 40-byte nonce, compressed s2 zero-padded to 625 bytes), and applies the
round-3 reference verifier's decoding checks. The verification is plutus-falcon's standard/uplc/fref.py.
With h2p=h2p_keccak and header=0x29 it models plutus-falcon's ethfalcon-v4 verifier instead: ETHFALCON's
Keccak-PRNG hash-to-point on the same encodings, with the header byte 0x29 that ZKNox's reference writes."""
import hashlib
from Crypto.Hash import keccak
Q, N, BOUND = 12289, 512, 34034726

def enc_pk(h):
    """The standard 897-byte public key from the 512 coefficients of h."""
    acc = 0
    for v in h: acc = (acc << 14) | v
    return b"\x09" + acc.to_bytes(896, "big")

def decode_pk(pk):
    if len(pk) != 897 or pk[0] != 0x09: return None
    acc = int.from_bytes(pk[1:], "big")
    h = [(acc >> (14 * (N - 1 - i))) & 0x3FFF for i in range(N)]
    return None if any(v >= Q for v in h) else h

def decode_s2(buf):
    """comp_decode of the 625-byte field: rejects a magnitude over 2047, a negative zero, running out
    of bits and non-zero padding."""
    bits = [(b >> t) & 1 for b in buf for t in range(7, -1, -1)]
    p, out, L = 0, [], len(bits)
    for _ in range(N):
        if p + 8 > L: return None
        s, m = bits[p], int("".join(map(str, bits[p + 1:p + 8])), 2); p += 8
        k = 0
        while True:
            if p >= L: return None
            bit = bits[p]; p += 1
            if bit == 1: break
            k += 1
            if m + 128 * k > 2047: return None
        m += 128 * k
        if s == 1 and m == 0: return None
        out.append(-m if s else m)
    return None if any(bits[p:]) else out

def _sample(stream_of):
    c, n = [], 0
    while True:
        stream = stream_of(n)
        for i in range(0, len(stream), 2):
            t = (stream[i] << 8) | stream[i + 1]
            if t < 5 * Q:
                c.append(t % Q)
                if len(c) == N: return c
        n += 1

def h2p_shake(nonce, msg):
    """Standard Falcon: SHAKE256(nonce || msg), 16-bit big-endian samples kept below 5q."""
    sh = hashlib.shake_256(nonce + msg)
    def chunk(n):                      # 9 blocks of 136 bytes first, then one block at a time
        return sh.digest(136 * 9) if n == 0 else sh.digest(136 * (9 + n))[136 * (8 + n):]
    return _sample(chunk)

def h2p_keccak(nonce, msg):
    """ETHFALCON (EIP-8052 Keccak-PRNG): seed = keccak256(nonce || msg), block i = keccak256(seed || uint64_be(i))."""
    k256 = lambda b: keccak.new(digest_bits=256, data=b).digest()
    seed = k256(nonce + msg)
    return _sample(lambda n: k256(seed + n.to_bytes(8, "big")))

def verify(pk, msg, sig, h2p=h2p_shake, header=0x39):
    if len(pk) != 897 or len(sig) != 666 or sig[0] != header: return False
    h = decode_pk(pk)
    s2 = decode_s2(sig[41:]) if h is not None else None
    if s2 is None: return False
    c = h2p(sig[1:41], msg)
    p = [0] * N
    for i, a in enumerate(s2):
        if a:
            for j, b in enumerate(h):
                if i + j < N: p[i + j] += a * b
                else: p[i + j - N] -= a * b
    norm = 0
    for i in range(N):
        v = (c[i] - p[i]) % Q
        if v > Q // 2: v -= Q
        norm += v * v + s2[i] * s2[i]
    return norm <= BOUND
