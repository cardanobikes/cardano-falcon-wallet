"""Rebuilds the pay context of cardanobikes/cardano-passkey-wallet (traced from Aiken) with
offchain/context.py and checks every byte, plus the intent it signs."""
import json, os, sys
HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "offchain"))
from pdata import decode, encode, intent_of_context
from context import *

golden = json.load(open(os.path.join(HERE, "golden_passkey_pay_context.json")))
raw = bytes.fromhex(golden["cbor"])
redeemer = decode(raw).fields[1]               # the passkey assertion, reused as is
txid, wallet, stake, payee = b"\xaa" * 32, b"\xab" * 28, b"\x5a" * 28, b"\xcc" * 28
wallet_addr = address(script_cred(wallet), vk_cred(stake))
ref0 = out_ref(txid, 0)
inputs = [tx_in(ref0, output(wallet_addr, lovelace(50_000_000)))]
outputs = [output(address(vk_cred(payee)), lovelace(10_000_000)), output(wallet_addr, lovelace(39_500_000))]
ctx = spending_context(tx_info(inputs, outputs, 500_000, [(spend_purpose(ref0), redeemer)], b"\xdd" * 32), redeemer, ref0)
assert encode(ctx) == raw, "builder differs from the ledger-shaped context Aiken traced"
assert intent_of_context(b"cardanochest/passkey-wallet/v1", ctx).hex() == golden["intent"]
print("context builder matches Aiken's ScriptContext byte for byte, and the intent matches")
