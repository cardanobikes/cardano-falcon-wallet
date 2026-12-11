"""Builds test transactions for the Falcon wallet v4 (v3 with the domain tag BIKES/falcon-wallet/v4 and the
canary-gated Ed25519 path, redeemer Classic = Constr 0 []). Built from v3's generator, for the Falcon wallet v3 (v2 with the BIKES domain tag) (spending, certifying, rewarding and voting):
two fresh Falcon-512 keys (ETHFALCON, ZKNox pythonref), signatures over the v2 intents, full
ScriptContexts, and each case's expected result from a model of the validator.

    ETHFALCON_PYTHONREF=/path/to/ETHFALCON/pythonref python3 tests/make_vectors_v4.py [keccak|shake256]

keccak (default) writes tests/cases_v4.json and expected_v4.json; shake256 writes them to
tests/shake256/ for the standard-Falcon wallet.
"""
import hashlib, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "offchain"), HERE,
                os.environ.get("ETHFALCON_PYTHONREF", os.path.join(HERE, "..", "..", "ETHFALCON", "pythonref"))]
from falcon import SecretKey, PublicKey, decompress, HEAD_LEN, SALT_LEN
from keccak_prng import KeccakPRNG
from shake import SHAKE
from pdata import Constr, Map, encode, intent
from context import *
from falcon_model import enc_pk, enc_sig, verify, keccak_stream, shake_stream

VARIANT = sys.argv[1] if len(sys.argv) > 1 else "keccak"
XOF, STREAM, OUT = {"keccak": (KeccakPRNG, keccak_stream, HERE),
                    "shake256": (SHAKE, shake_stream, os.path.join(HERE, "shake256"))}[VARIANT]
DOMAIN = b"BIKES/falcon-wallet/v4"
CANARY, OWNER = b"\xca" * 28, b"\x0e" * 28
CLASSIC = Constr(0, [])
TRUE, FALSE = Constr(1, []), Constr(0, [])

def keypair():
    sk = SecretKey(512); pk = PublicKey(512, sk.h)
    return sk, pk, enc_pk(list(pk.pk))

def falcon_sign(key, msg):
    sk, pk, _ = key
    sig = sk.sign(msg, xof=XOF)
    assert pk.verify(msg, sig, xof=XOF)
    s1 = decompress(sig[HEAD_LEN + SALT_LEN:], pk.sig_bytelen - HEAD_LEN - SALT_LEN, 512)
    return enc_sig(sig[HEAD_LEN:HEAD_LEN + SALT_LEN].hex(), s1)

def verify_all(triples):
    return [verify(pk, msg, sig, STREAM) for pk, msg, sig in triples]

# ---- the v2 intent and a model of the validator ----
SIGNED = [2, 3, 4, 5, 6, 7, 12, 13, 15]
def intent_v2(info):
    f = info.fields
    return hashlib.blake2b(DOMAIN + encode([[i.fields[0] for i in f[0]]] + [f[k] for k in SIGNED]),
                           digest_size=32).digest()

pay_cred = lambda i: i.fields[1].fields[0].fields[0]
def purpose_cred(p):
    if p.tag == 2: return p.fields[0]
    if p.tag == 3: return p.fields[1].fields[0]
    if p.tag == 4: return p.fields[0].fields[0]
    return None

def model_needs(pk, ctx):
    """The validator's decision: True/False, or the (pk, msg, sig) whose FIPS 205 check decides it."""
    info, redeemer, sinfo = ctx.fields
    tag, key, inputs = sinfo.tag, sinfo.fields[0], info.fields[0]
    if tag == 1:
        own = [i for i in inputs if i.fields[0] == key]
        if not own: return False
        cred = pay_cred(own[0])
    elif tag == 2: cred = key
    elif tag == 3: cred = sinfo.fields[1].fields[0]
    elif tag == 4: cred = key.fields[0]
    else: return False                                   # minting, proposing
    mine = [i for i in inputs if pay_cred(i) == cred]
    if mine: is_me = tag == 1 and mine[0].fields[0] == key
    else:
        first = next((p for p, _ in info.fields[9].pairs if purpose_cred(p) == cred), None)
        if first is None: return False
        is_me = first.tag == tag and first.fields[0] == key
    if not is_me: return True
    if isinstance(redeemer, Constr):
        # Classic: the owner signed, and a reference input holds exactly one empty-named canary token.
        def canary_qty(r):
            v = dict(r.fields[1].fields[1].pairs).get(CANARY)
            return dict(v.pairs).get(b"") if v is not None else None
        return OWNER in info.fields[8] and any(canary_qty(r) == 1 for r in info.fields[1])
    if not isinstance(redeemer, bytes): return False
    return (pk, intent_v2(info), redeemer)

# ---- Plutus V3 data for certificates, withdrawals and votes ----
def just(x): return Constr(0, [x])
def reg_staking(cred, dep): return Constr(0, [cred, just(dep)])
def unreg_staking(cred, dep): return Constr(1, [cred, just(dep)])
def deleg_stake(cred, pool): return Constr(2, [cred, Constr(0, [pool])])
def deleg_vote(cred, drep_cred): return Constr(2, [cred, Constr(1, [Constr(0, [drep_cred])])])
def reg_drep(cred, dep): return Constr(4, [cred, dep])
def unreg_drep(cred, dep): return Constr(6, [cred, dep])
def drep_voter(cred): return Constr(1, [cred])
def action_id(txid, ix): return Constr(0, [txid, ix])
VOTE_NO, VOTE_YES, ABSTAIN = Constr(0, []), Constr(1, []), Constr(2, [])
def interval(lo=None, hi=None):
    lower = Constr(0, [Constr(0, []), TRUE]) if lo is None else Constr(0, [Constr(1, [lo]), TRUE])
    upper = Constr(0, [Constr(2, []), TRUE]) if hi is None else Constr(0, [Constr(1, [hi]), FALSE])
    return Constr(0, [lower, upper])

P_SPEND, P_MINT, P_REWARD, P_CERT, P_VOTE, P_PROPOSE = 1, 0, 2, 3, 4, 5
def purpose(kind, *f): return Constr(kind, list(f))

def info_v2(inputs, outputs, fee, redeemers, certs=(), wdrl=(), votes=(), valid=None, mint=(), proposals=(),
            donation=None, refs=(), signers=()):
    """TxInfo with its redeemers in ledger order: spending, minting, certifying, rewarding, voting, proposing."""
    order = {P_SPEND: 0, P_MINT: 1, P_CERT: 2, P_REWARD: 3, P_VOTE: 4, P_PROPOSE: 5}
    reds = sorted(redeemers, key=lambda pr: (order[pr[0].tag], encode(pr[0])))
    return Constr(0, [list(inputs), list(refs), list(outputs), fee, Map(list(mint)), list(certs), Map(list(wdrl)),
                      valid if valid is not None else EVERYTHING, list(signers), Map(reds), Map([]), b"\xdd" * 32,
                      Map(list(votes)), list(proposals), NONE, NONE if donation is None else just(donation)])

def run_as(info, sinfo):
    """The context for one run: the redeemer is the one the transaction carries for this purpose."""
    key = Constr(sinfo.tag, sinfo.fields[:1] if sinfo.tag != P_CERT else sinfo.fields)
    if sinfo.tag == P_SPEND: key = Constr(1, [sinfo.fields[0]])
    red = next(r for p, r in info.fields[9].pairs if p == key)
    return Constr(0, [info, red, sinfo])

def with_redeemer(info, sinfo, red):
    c = run_as(info, sinfo); c.fields[1] = red; return c

# ---- the cases ----
TXID, FUND_TXID = b"\xaa" * 32, b"\xbb" * 32
W, OTHER, PAYEE, POOL, FUNDER = b"\xab" * 28, b"\x01" * 28, b"\xcc" * 28, b"\x9f" * 28, b"\x77" * 28
WC, OC = script_cred(W), script_cred(OTHER)
wallet_addr = address(WC, WC)                            # payment and stake credential: the same script
def wallet_in(n, ada): return tx_in(out_ref(TXID, n), output(wallet_addr, lovelace(ada * 1_000_000)))
def fund_in(n, ada): return tx_in(out_ref(FUND_TXID, n), output(address(vk_cred(FUNDER)), lovelace(ada * 1_000_000)))
def key_out(key, n): return output(address(vk_cred(key)), lovelace(n))
def wallet_out(n): return output(wallet_addr, lovelace(n))
GOV = action_id(b"\x42" * 32, 0)
CANARY_TXID = b"\xc0" * 32
def canary_ref(policy=None, n=1, name=b""):
    p = policy or CANARY
    return tx_in(out_ref(CANARY_TXID, 0), output(address(script_cred(p)),
                 Map([(b"", Map([(b"", 10_000_000)])), (p, Map([(name, n)]))])))

def spend_info(sinfo_ref): return Constr(1, [sinfo_ref, NONE])

if __name__ == "__main__":
    # The transactions, each with placeholder redeemers; signatures are filled in below.
    tx = {}
    # 1. pay: one wallet input, signed by the spend.
    tx["pay"] = dict(ins=[wallet_in(0, 50)], outs=[key_out(PAYEE, 10_000_000), wallet_out(39_100_000)], fee=900_000,
                     valid=interval(1_700_000_000_000, 1_700_000_600_000), signer=purpose(P_SPEND, out_ref(TXID, 0)))
    # 2. register the stake credential and delegate it to a pool, fee and deposit from another key.
    tx["reg-deleg"] = dict(ins=[fund_in(0, 100)], outs=[key_out(FUNDER, 97_100_000)], fee=900_000,
                           certs=[reg_staking(WC, 2_000_000), deleg_stake(WC, POOL)],
                           signer=purpose(P_CERT, 0, reg_staking(WC, 2_000_000)))
    # 3. register the wallet as a DRep and delegate its stake's votes to it.
    tx["drep-reg"] = dict(ins=[fund_in(1, 600)], outs=[key_out(FUNDER, 99_100_000)], fee=900_000,
                          certs=[reg_drep(WC, 500_000_000), deleg_vote(WC, WC)],
                          signer=purpose(P_CERT, 0, reg_drep(WC, 500_000_000)))
    # 4. withdraw zero rewards.
    tx["withdraw"] = dict(ins=[fund_in(2, 10)], outs=[key_out(FUNDER, 9_100_000)], fee=900_000,
                          wdrl=[(WC, 0)], signer=purpose(P_REWARD, WC))
    # 5. vote as a DRep.
    tx["vote"] = dict(ins=[fund_in(3, 10)], outs=[key_out(FUNDER, 9_100_000)], fee=900_000,
                      votes=[(drep_voter(WC), Map([(GOV, ABSTAIN)]))], signer=purpose(P_VOTE, drep_voter(WC)))
    # 6. spend from the wallet and deregister both credentials: the spend signs, the certificates defer.
    tx["spend-dereg"] = dict(ins=[wallet_in(1, 20), fund_in(4, 10)],
                             outs=[wallet_out(521_100_000), key_out(FUNDER, 10_000_000)], fee=900_000,
                             certs=[unreg_drep(WC, 500_000_000), unreg_staking(WC, 2_000_000)],
                             signer=purpose(P_SPEND, out_ref(TXID, 1)))
    # 7. another script's spend and withdrawal share the transaction; the wallet's certificate still signs.
    #    An input with the wallet as stake credential only (another payment script) isn't the wallet's.
    stake_only = tx_in(out_ref(FUND_TXID, 5), output(address(OC, WC), lovelace(5_000_000)))
    tx["other-script-first"] = dict(ins=[fund_in(6, 10), stake_only], outs=[key_out(FUNDER, 12_100_000)], fee=900_000,
                                    certs=[deleg_stake(WC, POOL)], wdrl=[(OC, 0)],
                                    signer=purpose(P_CERT, 0, deleg_stake(WC, POOL)))

    # The canary-gated Ed25519 path (redeemer Classic on the checking run).
    for name, refs, signers in [("classic-pay", [canary_ref()], [OWNER]), ("classic-no-canary", [], [OWNER]),
                                ("classic-fake-canary", [canary_ref(policy=b"\xcb" * 28)], [OWNER]),
                                ("classic-canary-quantity-2", [canary_ref(n=2)], [OWNER]),
                                ("classic-canary-other-name", [canary_ref(name=b"x")], [OWNER]),
                                ("classic-no-owner", [canary_ref()], [PAYEE]),
                                ("classic-owner-among-others", [tx_in(out_ref(CANARY_TXID, 1), output(address(vk_cred(FUNDER)), lovelace(2_000_000))), canary_ref()], [PAYEE, OWNER])]:
        tx[name] = dict(ins=[wallet_in(0, 50), wallet_in(1, 30)], outs=[key_out(PAYEE, 10_000_000), wallet_out(69_100_000)],
                        fee=900_000, signer=purpose(P_SPEND, out_ref(TXID, 0)), refs=refs, signers=signers, classic=True)
    tx["classic-certs"] = dict(ins=[fund_in(7, 600)], outs=[key_out(FUNDER, 97_100_000)], fee=900_000,
                               certs=[reg_staking(WC, 2_000_000), deleg_stake(WC, POOL), reg_drep(WC, 500_000_000), deleg_vote(WC, WC)],
                               signer=purpose(P_CERT, 0, reg_staking(WC, 2_000_000)), refs=[canary_ref()], signers=[OWNER], classic=True)
    tx["classic-withdraw"] = dict(ins=[fund_in(8, 10)], outs=[key_out(FUNDER, 9_100_000)], fee=900_000,
                                  wdrl=[(WC, 0)], signer=purpose(P_REWARD, WC), refs=[canary_ref()], signers=[OWNER], classic=True)
    # The Falcon path with the canary shown and the owner signing too: still the signature decides.
    tx["pay-with-canary"] = dict(ins=[wallet_in(0, 50)], outs=[key_out(PAYEE, 10_000_000), wallet_out(39_100_000)], fee=900_000,
                                 signer=purpose(P_SPEND, out_ref(TXID, 0)), refs=[canary_ref()], signers=[OWNER])

    infos, msgs = {}, {}
    for name, t in tx.items():
        reds = []
        for i in t["ins"]:
            if pay_cred(i) in (WC, OC): reds.append((purpose(P_SPEND, i.fields[0]), b""))
        for k, c in enumerate(t.get("certs", [])): reds.append((purpose(P_CERT, k, c), b""))
        for c, _ in t.get("wdrl", []): reds.append((purpose(P_REWARD, c), b""))
        for v, _ in t.get("votes", []): reds.append((purpose(P_VOTE, v), b""))
        info = info_v2(t["ins"], t["outs"], t["fee"], reds, t.get("certs", ()), t.get("wdrl", ()), t.get("votes", ()),
                       t.get("valid"), refs=t.get("refs", ()), signers=t.get("signers", ()))
        infos[name] = info; msgs[name] = intent_v2(info)
    names = list(tx)
    A, Bk = keypair(), keypair()
    pk_a, pk_b = A[2], Bk[2]
    sigs = [falcon_sign(A, msgs[n]) for n in names]
    # v1-style signature over the same pay (domain v1, refs and outputs only): must not verify under v3.
    sig_v1 = falcon_sign(A, intent(b"cardanochest/falcon-wallet/v1", [i.fields[0] for i in tx["pay"]["ins"]],
                                   tx["pay"]["outs"]))

    # v2 signature over the same pay (old cardanochest tag, same fields): must not verify under v3.
    pay_f = infos["pay"].fields
    sig_v2 = falcon_sign(A, hashlib.blake2b(b"cardanochest/falcon-wallet/v2" + encode([[i.fields[0] for i in pay_f[0]]] + [pay_f[k] for k in SIGNED]), digest_size=32).digest())
    # v3 signature over the same pay (v3 tag, same fields): must not verify under v4.
    sig_v3 = falcon_sign(A, hashlib.blake2b(b"BIKES/falcon-wallet/v3" + encode([[i.fields[0] for i in pay_f[0]]] + [pay_f[k] for k in SIGNED]), digest_size=32).digest())
    def classic_info(name):
        info = infos[name]
        pairs = [(p, CLASSIC if p == tx[name]["signer"] else r) for p, r in info.fields[9].pairs]
        f = list(info.fields); f[9] = Map(pairs); return Constr(0, f)
    def with_red(name, red):
        info = infos[name]
        pairs = [(p, red if p == tx[name]["signer"] else r) for p, r in info.fields[9].pairs]
        f = list(info.fields); f[9] = Map(pairs); return Constr(0, f)

    def signed(name, sig=None):
        """The transaction's TxInfo with the signature in the signing purpose's redeemer."""
        info = infos[name]
        sig = sigs[names.index(name)] if sig is None else sig
        pairs = [(p, sig if p == tx[name]["signer"] else r) for p, r in info.fields[9].pairs]
        f = list(info.fields); f[9] = Map(pairs)
        return Constr(0, f)
    def changed(name, k, value, sig=None):
        info = signed(name, sig); f = list(info.fields); f[k] = value; return Constr(0, f)

    def tampered(s): b = bytearray(s); b[1300] ^= 4; return bytes(b)
    sp = lambda name, n: spend_info(out_ref(TXID, n))
    cert = lambda name, k: Constr(P_CERT, [k, tx[name]["certs"][k]])
    rew = lambda c: Constr(P_REWARD, [c])
    vote = lambda c: Constr(P_VOTE, [drep_voter(c)])
    cases = [
        ("pay", pk_a, run_as(signed("pay"), sp("pay", 0))),
        ("pay-tampered-signature", pk_a, run_as(signed("pay", tampered(sigs[0])), sp("pay", 0))),
        ("pay-other-key", pk_b, run_as(signed("pay"), sp("pay", 0))),
        ("pay-v1-signature", pk_a, run_as(signed("pay", sig_v1), sp("pay", 0))),
        ("pay-v2-signature", pk_a, run_as(signed("pay", sig_v2), sp("pay", 0))),
        ("pay-v3-signature", pk_a, run_as(signed("pay", sig_v3), sp("pay", 0))),
        ("pay-classic-no-canary-no-owner", pk_a, run_as(with_red("pay", CLASSIC), sp("pay", 0))),
        ("classic-pay", pk_a, run_as(classic_info("classic-pay"), sp("classic-pay", 0))),
        ("classic-pay-other-input-defers", pk_a, run_as(classic_info("classic-pay"), sp("classic-pay", 1))),
        ("classic-pay-int-redeemer", pk_a, run_as(with_red("classic-pay", 0), sp("classic-pay", 0))),
        ("classic-pay-list-redeemer", pk_a, run_as(with_red("classic-pay", []), sp("classic-pay", 0))),
        ("classic-pay-empty-signature", pk_a, run_as(with_red("classic-pay", b""), sp("classic-pay", 0))),
        ("classic-no-canary", pk_a, run_as(classic_info("classic-no-canary"), sp("classic-no-canary", 0))),
        ("classic-fake-canary", pk_a, run_as(classic_info("classic-fake-canary"), sp("classic-fake-canary", 0))),
        ("classic-canary-quantity-2", pk_a, run_as(classic_info("classic-canary-quantity-2"), sp("classic-canary-quantity-2", 0))),
        ("classic-canary-other-name", pk_a, run_as(classic_info("classic-canary-other-name"), sp("classic-canary-other-name", 0))),
        ("classic-no-owner", pk_a, run_as(classic_info("classic-no-owner"), sp("classic-no-owner", 0))),
        ("classic-owner-among-others", pk_a, run_as(classic_info("classic-owner-among-others"), sp("classic-owner-among-others", 0))),
        ("classic-certs-first", pk_a, run_as(classic_info("classic-certs"), cert("classic-certs", 0))),
        ("classic-certs-drep-defers", pk_a, run_as(classic_info("classic-certs"), cert("classic-certs", 2))),
        ("classic-withdraw", pk_a, run_as(classic_info("classic-withdraw"), rew(WC))),
        ("pay-with-canary", pk_a, run_as(signed("pay-with-canary"), sp("pay-with-canary", 0))),
        ("pay-fee-changed", pk_a, run_as(changed("pay", 3, 1_000_000), sp("pay", 0))),
        ("pay-validity-changed", pk_a, run_as(changed("pay", 7, interval(1_700_000_000_000, None)), sp("pay", 0))),
        ("pay-validity-dropped", pk_a, run_as(changed("pay", 7, EVERYTHING), sp("pay", 0))),
        ("pay-withdrawal-added", pk_a, run_as(changed("pay", 6, Map([(OC, 5_000_000)])), sp("pay", 0))),
        ("pay-donation-added", pk_a, run_as(changed("pay", 15, just(5_000)), sp("pay", 0))),
        ("reg-deleg-first-certificate", pk_a, run_as(signed("reg-deleg"), cert("reg-deleg", 0))),
        ("reg-deleg-second-certificate-defers", pk_a, run_as(signed("reg-deleg"), cert("reg-deleg", 1))),
        ("reg-deleg-unsigned", pk_a, run_as(infos["reg-deleg"], cert("reg-deleg", 0))),
        ("reg-deleg-pool-changed", pk_a, run_as(changed("reg-deleg", 5, [reg_staking(WC, 2_000_000), deleg_stake(WC, b"\x66" * 28)]),
                                                cert("reg-deleg", 0))),
        ("drep-reg-first-certificate", pk_a, run_as(signed("drep-reg"), cert("drep-reg", 0))),
        ("drep-reg-second-certificate-defers", pk_a, run_as(signed("drep-reg"), cert("drep-reg", 1))),
        ("drep-reg-tampered", pk_a, run_as(signed("drep-reg", tampered(sigs[2])), cert("drep-reg", 0))),
        ("withdraw", pk_a, run_as(signed("withdraw"), rew(WC))),
        ("withdraw-amount-changed", pk_a, run_as(changed("withdraw", 6, Map([(WC, 1)])), rew(WC))),
        ("vote", pk_a, run_as(signed("vote"), vote(WC))),
        ("vote-changed", pk_a, run_as(changed("vote", 12, Map([(drep_voter(WC), Map([(GOV, VOTE_YES)]))])), vote(WC))),
        ("vote-other-key", pk_b, run_as(signed("vote"), vote(WC))),
        ("spend-dereg-spend-signs", pk_a, run_as(signed("spend-dereg"), sp("spend-dereg", 1))),
        ("spend-dereg-certificate-defers", pk_a, run_as(signed("spend-dereg"), cert("spend-dereg", 0))),
        ("spend-dereg-certificate-defers-unsigned", pk_a, run_as(infos["spend-dereg"], cert("spend-dereg", 1))),
        ("spend-dereg-spend-unsigned", pk_a, run_as(infos["spend-dereg"], sp("spend-dereg", 1))),
        ("other-script-first", pk_a, run_as(signed("other-script-first"), cert("other-script-first", 0))),
        ("minting-refused", pk_a, Constr(0, [signed("pay"), b"", Constr(0, [W])])),
        ("proposing-refused", pk_a, Constr(0, [signed("pay"), b"", Constr(5, [0, Constr(0, [])])])),
    ]
    needs = {cid: model_needs(pk, c) for cid, pk, c in cases}
    pending = [(cid, v) for cid, v in needs.items() if isinstance(v, tuple)]
    for (cid, _), ok in zip(pending, verify_all([v for _, v in pending])): needs[cid] = ok
    os.makedirs(OUT, exist_ok=True)
    out = {"cases": [{"id": cid, "args": [{"bytes": pk.hex()}, {"bytes": CANARY.hex()}, {"bytes": OWNER.hex()}, {"cbor": encode(c).hex()}]} for cid, pk, c in cases]}
    json.dump(out, open(os.path.join(OUT, "cases_v4.json"), "w"), indent=0)
    json.dump(needs, open(os.path.join(OUT, "expected_v4.json"), "w"), indent=1)
    for cid, v in needs.items(): print(f"{cid:44s} {'accept' if v else 'reject'}")
