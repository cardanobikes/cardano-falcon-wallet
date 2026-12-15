"""Generates falcon_wallet_v5_shake256.uplc: v3's wallet (one Plutus V3 script for a Falcon-512 wallet's
payment, stake and DRep credentials) around plutus-falcon's standard verifier, with the domain tag
BIKES/falcon-wallet/v5.

    wallet_v5(pk)(ctx): pk is the wallet's standard Falcon-512 public key (897 bytes: 0x09, then 512
    values of 14 bits, big-endian, as Data), applied once as the script parameter. The same script
    hash is the wallet's payment credential, its stake credential and its DRep credential, so the
    script runs for spending, rewarding (withdrawals), certifying (stake registration, delegation,
    DRep certificates) and voting. Minting and proposing are refused.

    One run per transaction checks the signature: the wallet's first input if the transaction
    spends from the wallet, otherwise the first entry in the transaction's redeemers whose
    credential is the wallet's. Every other run of the script in the transaction finds the same
    one and defers to it. The checking run's redeemer is a standard padded Falcon-512 signature
    (666 bytes: 0x39, the 40-byte nonce, compressed s2 zero-padded to 625 bytes) over

        blake2b_256("BIKES/falcon-wallet/v5" || serialiseData([input refs, outputs, fee, mint,
                    certificates, withdrawals, validity range, votes, proposals, treasury donation]))

    a Plutus Data list of those TxInfo fields in TxInfo order (the input refs as a list of
    TxOutRefs), checked with falcon512_standard.uplc: plutus-falcon's standard/ verifier (round-3
    Falcon-512, SHAKE256 hash-to-point, the improve.blue plutus-falcon-512 record
    cardanobikes-greedy-20261215). The message is always 32 bytes, the verifier's cheapest case.
    v3's logic, unchanged; only the verifier, the encodings and the domain tag differ.
"""
import os, sys
HERE = os.path.dirname(__file__)
DOMAIN = b"BIKES/falcon-wallet/v5"

def B(n): return f"(builtin {n})"
def F(t, k=1):
    for _ in range(k): t = f"(force {t})"
    return t
def ap(f, *a):
    for x in a: f = f"[{f} {x}]"
    return f
def lam(vs, body):
    for v in reversed(vs): body = f"(lam {v} {body})"
    return body
def let(v, e, body): return f"[(lam {v} {body}) {e}]"
def iff(c, t, f): return f"(case {c} {f} {t})"          # case on a builtin bool: False branch first
def icase(n, *branches): return f"(case {n} {' '.join(branches)})"   # case on an integer: branch n
UNIT, ERR, FALSE = "(con unit ())", "(error)", "(con bool False)"
NOT_A_CRED = "(con data (I 0))"                              # equals no credential
def I(n): return f"(con integer {n})"
head = lambda l: ap(F(B("headList")), l)
tail = lambda l: ap(F(B("tailList")), l)
fst = lambda p: ap(F(B("fstPair"), 2), p)
snd = lambda p: ap(F(B("sndPair"), 2), p)
fields = lambda d: snd(ap(B("unConstrData"), d))
eqd = lambda a, b: ap(B("equalsData"), a, b)
eqi = lambda a, b: ap(B("equalsInteger"), a, b)
cons = lambda x, l: ap(F(B("mkCons")), x, l)
def choose(l, nil, cons_): return F(ap(F(B("chooseList"), 2), l, f"(delay {nil})", f"(delay {cons_})"))
def tails(l, k):
    for _ in range(k): l = tail(l)
    return l

# TxInInfo = Constr 0 [ref, txout]; txout = Constr 0 [address, value, datum, ref script];
# address = Constr 0 [payment credential, stake credential]
ref_of = lambda i: head(fields(i))
cred_of = lambda i: head(fields(head(fields(head(tail(fields(i)))))))

# ScriptInfo: 0 minting, 1 spending [ref, datum], 2 rewarding [cred], 3 certifying [index, cert],
# 4 voting [voter], 5 proposing. A certificate's and a voter's own credential is field 0 (a
# PubKeyHash for pool certificates and pool voters, which never equals a script credential).
own_cred = icase("w_tag",
    ERR,                                                             # minting
    ap("w_find", "w_find", "w_inputs"),                              # spending: own input's payment credential
    "w_key",                                                         # rewarding
    head(fields(head(tail("w_args")))),                              # certifying
    head(fields("w_key")))                                           # voting; proposing falls off the end: error
find_own = lam(["w_self", "w_l"], choose("w_l", ERR,
    let("w_i", head("w_l"), iff(eqd(ref_of("w_i"), "w_key"), cred_of("w_i"), ap("w_self", "w_self", tail("w_l"))))))

# The same credential for a ScriptPurpose in txInfoRedeemers. Spending purposes are left out: this
# is only consulted when no input belongs to the wallet.
purpose_cred = icase("w_pt", NOT_A_CRED, NOT_A_CRED, head("w_pf"), head(fields(head(tail("w_pf")))),
                     head(fields(head("w_pf"))), NOT_A_CRED)

# Is this run the one that checks the signature? The wallet's first input if there is one, else the
# first redeemer entry whose credential is the wallet's. Compared by ScriptInfo tag and field 0
# (output ref, credential, certificate index or voter), which identify a purpose.
scan_redeemers = lam(["w_self", "w_l"], choose("w_l", ERR,
    let("w_p", ap(B("unConstrData"), fst(head("w_l"))),
    let("w_pt", fst("w_p"), let("w_pf", snd("w_p"),
    iff(eqd(purpose_cred, "w_cred"),
        iff(eqi("w_pt", "w_tag"), eqd(head("w_pf"), "w_key"), FALSE),
        ap("w_self", "w_self", tail("w_l"))))))))
scan_inputs = lam(["w_self", "w_l"], choose("w_l",
    ap("w_scan_r", "w_scan_r", ap(B("unMapData"), head(tails("w_info", 9)))),
    let("w_i", head("w_l"),
        iff(eqd(cred_of("w_i"), "w_cred"),
            iff(eqi("w_tag", I(1)), eqd(ref_of("w_i"), "w_key"), FALSE),
            ap("w_self", "w_self", tail("w_l"))))))

map_refs = lam(["w_self", "w_l"], choose("w_l", ap(B("mkNilData"), UNIT),
    cons(ref_of(head("w_l")), ap("w_self", "w_self", tail("w_l")))))

# [input refs, outputs, fee, mint, certificates, withdrawals, validity range, votes, proposals, donation]:
# TxInfo fields 0 (as refs), 2-7, 12, 13 and 15, walking the field list once.
PICKS = [2, 3, 4, 5, 6, 7, 12, 13, 15]
def signed_fields():
    l = ap(B("mkNilData"), UNIT)
    for k in reversed(PICKS): l = cons(head(f"w_t{k}"), l)
    l = cons(ap(B("listData"), ap("w_map", "w_map", "w_inputs")), l)
    prev, lets = 0, []
    for k in PICKS:
        lets.append((f"w_t{k}", tails("w_info" if prev == 0 else f"w_t{prev}", k - prev)))
        prev = k
    for v, e in reversed(lets): l = let(v, e, l)
    return l
msg = ap(B("blake2b_256"), ap(B("appendByteString"), f"(con bytestring #{DOMAIN.hex()})",
         ap(B("serialiseData"), ap(B("listData"), signed_fields()))))

def lets(bindings, body):
    for v, e in reversed(bindings): body = let(v, e, body)
    return body

body = lets([
    ("w_fields", fields("ctx")),
    ("w_info", fields(head("w_fields"))),
    ("w_rest", tail("w_fields")),
    ("w_redeemer", head("w_rest")),
    ("w_sinfo", ap(B("unConstrData"), head(tail("w_rest")))),
    ("w_tag", fst("w_sinfo")),
    ("w_args", snd("w_sinfo")),
    ("w_key", head("w_args")),
    ("w_inputs", ap(B("unListData"), head("w_info"))),
    ("w_find", find_own),
    ("w_cred", own_cred),
    ("w_scan_r", scan_redeemers),
    ("w_scan_i", scan_inputs),
  ], iff(ap("w_scan_i", "w_scan_i", "w_inputs"),
         let("w_map", map_refs, iff(ap("<<VERIFIER>>", "pkd", ap(B("bData"), msg), "w_redeemer"), UNIT, ERR)),
         UNIT))

# usage: gen_wallet_v5.py [verifier.uplc] [out.uplc]
src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "falcon512_standard.uplc")
falcon = open(src).read().strip()
assert falcon.startswith("(program 1.1.0 ") and falcon.endswith(")")
falcon_term = falcon[len("(program 1.1.0 "):-1]
out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "falcon_wallet_v5_shake256.uplc")
# The verifier is inlined where it's called, so runs that defer never set it up.
open(out, "w").write(f"(program 1.1.0 {lam(['pkd', 'ctx'], body.replace('<<VERIFIER>>', falcon_term))})")
print("wrote", out)
