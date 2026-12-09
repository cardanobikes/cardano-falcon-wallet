"""Generates falcon_wallet.uplc: a Plutus V3 spending validator for a Falcon-512 wallet.

    wallet(pk)(ctx): pk is the wallet's packed Falcon-512 public key (2,560 bytes, as Data),
    applied once as the script parameter. On the wallet's first input in the transaction, the
    redeemer is a packed signature (2,600 bytes) over
        blake2b_256("cardanochest/falcon-wallet/v1" || serialiseData(input refs) || serialiseData(outputs)),
    checked with one of plutus-falcon's verifiers: falcon512.uplc (ETHFALCON's Keccak-PRNG
    hash-to-point) or falcon512_shake256.uplc (standard SHAKE256). Later inputs
    from the same wallet take any redeemer: the ledger runs every input's script, so they defer to
    the first one, and the signature is checked once per transaction.
"""
import os, sys
HERE = os.path.dirname(__file__)
DOMAIN = b"cardanochest/falcon-wallet/v1"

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
UNIT, ERR = "(con unit ())", "(error)"
def I(n): return f"(con integer {n})"
head = lambda l: ap(F(B("headList")), l)
tail = lambda l: ap(F(B("tailList")), l)
fst = lambda p: ap(F(B("fstPair"), 2), p)
snd = lambda p: ap(F(B("sndPair"), 2), p)
fields = lambda d: snd(ap(B("unConstrData"), d))
eqd = lambda a, b: ap(B("equalsData"), a, b)
def choose(l, nil, cons): return F(ap(F(B("chooseList"), 2), l, f"(delay {nil})", f"(delay {cons})"))

# TxInInfo = Constr 0 [ref, txout]; txout = Constr 0 [address, value, datum, ref script];
# address = Constr 0 [payment credential, stake credential]
ref_of = lambda i: head(fields(i))
cred_of = lambda i: head(fields(head(fields(head(tail(fields(i)))))))

find_own = lam(["w_self", "w_l"], choose("w_l", ERR,
    let("w_i", head("w_l"), iff(eqd(ref_of("w_i"), "w_own_ref"), cred_of("w_i"), ap("w_self", "w_self", tail("w_l"))))))
find_first = lam(["w_self", "w_l"], choose("w_l", ERR,
    let("w_i", head("w_l"), iff(eqd(cred_of("w_i"), "w_own_cred"), ref_of("w_i"), ap("w_self", "w_self", tail("w_l"))))))
map_refs = lam(["w_self", "w_l"], choose("w_l", ap(B("mkNilData"), UNIT),
    ap(F(B("mkCons")), ref_of(head("w_l")), ap("w_self", "w_self", tail("w_l")))))

msg = ap(B("blake2b_256"), ap(B("appendByteString"), f"(con bytestring #{DOMAIN.hex()})",
         ap(B("appendByteString"), ap(B("serialiseData"), ap(B("listData"), ap("w_map", "w_map", "w_inputs"))),
            ap(B("serialiseData"), "w_outputs"))))

body = let("w_fields", fields("ctx"),
  let("w_info", fields(head("w_fields")),
  let("w_rest", tail("w_fields"),
  let("w_redeemer", head("w_rest"),
  let("w_sinfo", ap(B("unConstrData"), head(tail("w_rest"))),
  iff(ap(B("equalsInteger"), fst("w_sinfo"), I(1)),                       # ScriptInfo: Spending
    let("w_own_ref", head(snd("w_sinfo")),
    let("w_inputs", ap(B("unListData"), head("w_info")),
    let("w_outputs", head(tail(tail("w_info"))),
    let("w_find", find_own, let("w_own_cred", ap("w_find", "w_find", "w_inputs"),
    let("w_first", find_first, let("w_first_ref", ap("w_first", "w_first", "w_inputs"),
    iff(eqd("w_first_ref", "w_own_ref"),
      let("w_map", map_refs,
        iff(ap("<<FALCON>>", "pkd", ap(B("bData"), msg), "w_redeemer"), UNIT, ERR)),
      UNIT)))))))),
    ERR))))))

# usage: gen_wallet.py [verifier.uplc] [out.uplc]
src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "falcon512.uplc")
falcon = open(src).read().strip()
assert falcon.startswith("(program 1.1.0 ") and falcon.endswith(")")
falcon_term = falcon[len("(program 1.1.0 "):-1]
out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "falcon_wallet.uplc")
# The verifier is inlined where it's called, so inputs that defer to the first one never set it up.
open(out, "w").write(f"(program 1.1.0 {lam(['pkd', 'ctx'], body.replace('<<FALCON>>', falcon_term))})")
print("wrote", out)
