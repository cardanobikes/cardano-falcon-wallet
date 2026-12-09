"""Model of plutus-falcon's on-chain verifier (falcon512.uplc) and its contract-friendly
encodings: the public key packed as 512 five-byte little-endian slots (2,560 bytes), and the
signature as the 40-byte salt plus s1 packed as five-byte slots offset by 2^39 (2,600 bytes)."""
from Crypto.Hash import keccak
q = 12289; N = 512; BOUND = 34034726; NBLK = 40
def k256(b): h = keccak.new(digest_bits=256); h.update(b); return h.digest()
def enc_pk(h): return b"".join(x.to_bytes(5, "little") for x in h)
def enc_sig(salt_hex, s1): return bytes.fromhex(salt_hex) + b"".join((x + (1 << 39)).to_bytes(5, "little") for x in s1)
import hashlib
def keccak_stream(salt, msg):
    """ETHFALCON hash-to-point stream: keccak256(salt || msg) as seed, then 40 blocks."""
    seed = k256(salt + msg); return b"".join(k256(seed + i.to_bytes(8, "big")) for i in range(NBLK))
def shake_stream(salt, msg):
    """Standard Falcon: SHAKE256(salt || msg), 9 blocks of 136 bytes."""
    return hashlib.shake_256(salt + msg).digest(136 * 9)
def verify(pk, msg, sig, stream_of=keccak_stream):
    if len(pk) != 2560 or len(sig) != 40 + 2560: return False
    stream = stream_of(sig[:40], msg)
    S = int.from_bytes(sig[40:], "little") - int.from_bytes(bytes([0, 0, 0, 0, 0x80]) * 512, "little")
    M = (1 << 20480) + 1; R = (S * int.from_bytes(pk, "little")) % M
    if R > M // 2: R -= M
    KR = q * ((1 << 39) // q + 1) - 6144
    T = (R + KR * int.from_bytes(bytes([1, 0, 0, 0, 0]) * 512, "little")).to_bytes(2560, "little")
    pe = pr = n2 = 0
    while pr < 2560:
        e = int.from_bytes(stream[pe:pe + 2], "big")
        if e < 5 * q:
            s = ((e - int.from_bytes(T[pr:pr + 5], "little")) % q) - 6144
            v = int.from_bytes(sig[40 + pr:45 + pr], "little") - (1 << 39); n2 += s * s + v * v; pr += 5
        pe += 2
    return n2 <= BOUND
