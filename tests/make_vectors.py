"""Builds the Falcon wallet's test transactions: two fresh Falcon-512 keys (ETHFALCON, ZKNox
pythonref), signatures over the intents, full ScriptContexts, and each case's expected result
from a model of the validator. Writes tests/cases.json, tests/expected.json, tests/keys.json.

    ETHFALCON_PYTHONREF=/path/to/ETHFALCON/pythonref python3 tests/make_vectors.py [keccak|shake256]

keccak (default) writes tests/; shake256 writes tests/shake256/ for the standard-Falcon wallet.
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "offchain"), HERE,
                os.environ.get("ETHFALCON_PYTHONREF", "ETHFALCON/pythonref")]
from falcon import SecretKey, PublicKey, decompress, HEAD_LEN, SALT_LEN
from keccak_prng import KeccakPRNG
from shake import SHAKE
from pdata import Constr, encode, intent
from context import *
from falcon_model import enc_pk, enc_sig, verify, keccak_stream, shake_stream

VARIANT = sys.argv[1] if len(sys.argv) > 1 else "keccak"
XOF, STREAM, OUT = {"keccak": (KeccakPRNG, keccak_stream, HERE),
                    "shake256": (SHAKE, shake_stream, os.path.join(HERE, "shake256"))}[VARIANT]

DOMAIN = b"cardanochest/falcon-wallet/v1"

def keypair():
    sk = SecretKey(512); pk = PublicKey(512, sk.h)
    return sk, pk, enc_pk(list(pk.pk))

def sign(key, msg):
    sk, pk, _ = key
    sig = sk.sign(msg, xof=XOF)
    assert pk.verify(msg, sig, xof=XOF)
    s1 = decompress(sig[HEAD_LEN + SALT_LEN:], pk.sig_bytelen - HEAD_LEN - SALT_LEN, 512)
    return enc_sig(sig[HEAD_LEN:HEAD_LEN + SALT_LEN].hex(), s1)

def model(pk, ctx):
    """The validator's decision, in Python."""
    info, redeemer, sinfo = ctx.fields
    if sinfo.tag != 1: return False
    own, inputs = sinfo.fields[0], info.fields[0]
    cred = lambda i: i.fields[1].fields[0].fields[0]
    own_in = [i for i in inputs if i.fields[0] == own]
    if not own_in: return False
    first = next(i for i in inputs if cred(i) == cred(own_in[0]))
    if first.fields[0] != own: return True
    if not isinstance(redeemer, bytes): return False
    return verify(pk, intent(DOMAIN, [i.fields[0] for i in inputs], info.fields[2]), redeemer, STREAM)

TXID, FOREIGN_TXID = b"\xaa" * 32, b"\xbb" * 32
WALLET, STAKE, PAYEE, THIEF, OTHER_SCRIPT = b"\xab" * 28, b"\x5a" * 28, b"\xcc" * 28, b"\xee" * 28, b"\x01" * 28
wallet_addr = address(script_cred(WALLET), vk_cred(STAKE))
def wallet_in(n, ada): return tx_in(out_ref(TXID, n), output(wallet_addr, lovelace(ada * 1_000_000)))
def key_out(key, lovelace_): return output(address(vk_cred(key)), lovelace(lovelace_))
def wallet_out(lovelace_): return output(wallet_addr, lovelace(lovelace_))
def ctx(inputs, outputs, own_n, redeemers):
    """redeemers: {input index: redeemer} for the wallet's inputs."""
    own = out_ref(TXID, own_n)
    reds = [(spend_purpose(out_ref(TXID, n)), r) for n, r in sorted(redeemers.items())]
    return spending_context(tx_info(inputs, outputs, 600_000, reds, b"\xdd" * 32), redeemers[own_n], own)

if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    A, Bk = keypair(), keypair()
    pay_in = [wallet_in(0, 50)]
    pay_out = [key_out(PAYEE, 10_000_000), wallet_out(39_400_000)]
    sig_pay = sign(A, intent(DOMAIN, [i.fields[0] for i in pay_in], pay_out))
    cons_in = [wallet_in(1, 20), wallet_in(2, 30), wallet_in(3, 40)]
    cons_out = [wallet_out(89_400_000)]
    sig_cons = sign(A, intent(DOMAIN, [i.fields[0] for i in cons_in], cons_out))
    tampered = bytearray(sig_pay); tampered[1300] ^= 4
    foreign = tx_in(out_ref(FOREIGN_TXID, 0), output(address(vk_cred(THIEF)), lovelace(2_000_000)))
    other_script = tx_in(out_ref(TXID, 0), output(address(script_cred(OTHER_SCRIPT)), lovelace(5_000_000)))
    not_spending = ctx(pay_in, pay_out, 0, {0: sig_pay}); not_spending.fields[2] = Constr(0, [WALLET])

    cases = [
        ("pay", A, ctx(pay_in, pay_out, 0, {0: sig_pay})),
        ("pay-tampered-signature", A, ctx(pay_in, pay_out, 0, {0: bytes(tampered)})),
        ("pay-changed-amount", A, ctx(pay_in, [key_out(PAYEE, 11_000_000), wallet_out(38_400_000)], 0, {0: sig_pay})),
        ("pay-extra-output", A, ctx(pay_in, pay_out + [key_out(THIEF, 1_000_000)], 0, {0: sig_pay})),
        ("pay-added-input", A, ctx(pay_in + [foreign], pay_out, 0, {0: sig_pay})),
        ("pay-other-wallet", Bk, ctx(pay_in, pay_out, 0, {0: sig_pay})),
        ("consolidate-first-input", A, ctx(cons_in, cons_out, 1, {1: sig_cons, 2: b"", 3: b""})),
        ("consolidate-second-input", A, ctx(cons_in, cons_out, 2, {1: sig_cons, 2: b"", 3: b""})),
        ("consolidate-third-input", A, ctx(cons_in, cons_out, 3, {1: sig_cons, 2: b"", 3: b""})),
        ("consolidate-first-input-unsigned", A, ctx(cons_in, cons_out, 1, {1: b"", 2: b"", 3: b""})),
        ("defer-to-another-script", A, ctx([other_script] + cons_in[:1], cons_out, 1, {1: b""})),
        ("not-a-spend", A, not_spending),
    ]
    json.dump({"cases": [{"id": cid, "args": [{"bytes": key[2].hex()}, {"cbor": encode(c).hex()}]} for cid, key, c in cases]},
              open(os.path.join(OUT, "cases.json"), "w"), indent=0)
    expected = {cid: model(key[2], c) for cid, key, c in cases}
    json.dump(expected, open(os.path.join(OUT, "expected.json"), "w"), indent=1)
    json.dump({"wallet_key": A[2].hex(), "other_key": Bk[2].hex(),
               "note": "Packed Falcon-512 public keys (2,560 bytes). Fresh TEST keys; the secret keys were not kept."},
              open(os.path.join(OUT, "keys.json"), "w"), indent=1)
    print(len(cases), "cases;", sum(expected.values()), "expected accepted:", [k for k, v in expected.items() if v])
