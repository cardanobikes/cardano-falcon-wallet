# cardano-falcon-wallet

A post-quantum wallet for Cardano with a reusable address, working today with no new builtins. Funds sit at a Plutus V3 script tied to one Falcon-512 key and are spent with a Falcon signature. Falcon is a many-time signature scheme, so the same address receives and spends again and again, unlike a one-time-key vault. It wraps the verifiers from [plutus-falcon](https://github.com/cardanochest/plutus-falcon).

| Variant | Execution per spend | CPU | Memory | Script with key |
|---|---|---|---|---|
| **ETHFALCON hash-to-point (Keccak-PRNG)** | **0.566 ADA** | 3.70B (37%) | 5.18M (**31%**) | 4,370 bytes |
| Standard Falcon-512 (SHAKE256) | 1.327 ADA | 7.06B (71%) | 14.17M (**86%**) | 5,221 bytes |

Both were measured with full ScriptContexts on improve.blue's `uplc-judge` and its pinned PV11 cost model; percentages are of one transaction's limits. A whole spend should cost about 0.93 ADA in fees with the ETHFALCON variant (estimate below). The standard variant works too, but leaves too little memory for any other script in the same transaction.

Not audited. The keys in the test vectors are fresh test keys whose secret halves weren't kept.

## How it works

| | |
|---|---|
| Script | `wallet(pk)(ctx)`, hand-written UPLC, parameterized by the wallet's packed Falcon-512 public key (2,560 bytes). Each wallet is its own script |
| Address | The wallet script as payment credential, with any stake credential |
| Datum | None needed |
| Redeemer | On the wallet's first input in the transaction: the packed signature (2,600 bytes). On its other inputs: anything, such as an empty byte string |
| Signed message | `blake2b_256("cardanochest/falcon-wallet/v1" ‖ serialiseData(input references) ‖ serialiseData(outputs))` |

- **What gets signed.** The validator rebuilds the message from its ScriptContext: every input reference (unique and spent once, so a signature can't be replayed) and every output (so nobody can redirect the funds or add an output). It can't be the transaction id: the body commits to the redeemer through `script_data_hash`, and the redeemer carries the signature. The message has the same shape as in [cardano-pq-vault](https://github.com/cardanochest/cardano-pq-vault) and [cardano-passkey-wallet](https://github.com/cardanochest/cardano-passkey-wallet), with its own domain tag.
- **One signature check per transaction.** Only the wallet's first input, in the ledger's input order, checks the signature. The wallet's other inputs pass because an earlier input from the same script exists. The ledger runs every input's script, so the transaction is only valid if that first one passes. Merging three deposits costs 0.568 + 0.003 + 0.003 ADA.
- **Encodings.** The key and signature arrive in plutus-falcon's contract-friendly packing: the public key as 512 five-byte slots, and the signature as the 40-byte salt plus s1 in five-byte slots offset by 2³⁹. A wallet packs a standard Falcon signature off-chain; see `tests/falcon_model.py`. The verifier itself (the lattice check by Kronecker substitution, the norm bound, and the hash-to-point) is plutus-falcon's, spliced in unchanged.

## Computing what to sign

`offchain/pdata.py` encodes Plutus Data exactly as the `serialiseData` builtin does, and computes the message from a transaction's input references and outputs. `offchain/context.py` builds those values in the ledger's Plutus V3 shape. Both are checked against Aiken: `tests/check_builder.py` rebuilds cardano-passkey-wallet's Aiken-traced ScriptContext byte for byte and recomputes the message it signs. The same code also reproduces the messages of cardano-pq-vault, with that repo's domain tag.

```python
from pdata import intent
msg = intent(b"cardanochest/falcon-wallet/v1", input_refs, outputs)   # 32 bytes to sign with Falcon
```

## Tests

`tests/make_vectors.py` makes two fresh Falcon-512 keys, signs the messages, builds full ScriptContexts and gets each case's expected result from a Python model of the validator. The judge agrees on all 12 cases in each variant:

| Case | Expected | ETHFALCON | SHAKE256 |
|---|---|---|---|
| Pay 10 ADA, change back to the wallet | Accepted | 0.5660 ADA | 1.3267 ADA |
| Merge 3 deposits: first input | Accepted | 0.5683 ADA | 1.3224 ADA |
| Merge 3 deposits: second and third inputs | Accepted | 0.0028, 0.0032 ADA | 0.0028, 0.0032 ADA |
| Tampered signature | Rejected | ✓ | ✓ |
| Changed amount | Rejected | ✓ | ✓ |
| Extra output | Rejected | ✓ | ✓ |
| Added input | Rejected | ✓ | ✓ |
| Another wallet's key | Rejected | ✓ | ✓ |
| First wallet input without a signature | Rejected | ✓ | ✓ |
| Deferring to another script's input | Rejected | ✓ | ✓ |
| Not a spend | Rejected | ✓ | ✓ |

## Fee estimate for a whole spend

Not measured on chain. Mainnet parameters (44 lovelace per byte plus 155,381; 15 lovelace per reference-script byte), a transaction of about 3.3 KB (2.7 KB of it the redeemer), the wallet as a reference script:

| Part | ETHFALCON | SHAKE256 |
|---|---|---|
| Size: 155,381 + 44 × ~3,300 | ~300,600 | ~300,600 |
| Execution (measured) | 566,000 | 1,326,700 |
| Reference script: 15 × script size | 65,550 | 78,315 |
| **Total** | **~0.93 ADA** | **~1.71 ADA** |

Each wallet deploys its own reference script once, a refundable deposit of roughly 20 ADA (ETHFALCON) or 24 ADA (SHAKE256), or it includes the script in every spend.

## Choosing between the post-quantum wallets

| | cardano-pq-vault (WOTS+C) | cardano-falcon-wallet (ETHFALCON) | [cardano-slh-dsa-wallet](https://github.com/cardanochest/cardano-slh-dsa-wallet) (SLH-DSA) |
|---|---|---|---|
| Standard | No NIST standard | FIPS 206 draft (variant hash) | FIPS 205, final |
| Security rests on | Hash functions | Lattices | Hash functions |
| Key use | One signature per key | Many signatures per key | Many signatures per key |
| Address | New address every spend | One address, reused | One address, reused |
| Execution per spend | 0.087 ADA | 0.566 ADA | 0.303 ADA |
| Whole spend (estimate) | ~0.39 ADA | ~0.93 ADA | ~0.88 ADA |
| Signer state | Must never reuse a key | Stateless | Stateless |
| Staking | Not possible | Any stake credential | Any stake credential |

## Limits

- **Hash-to-point.** The cheaper variant uses ETHFALCON's Keccak-PRNG hash-to-point from EIP-8052, not SHAKE256. The standard variant is included but needs 86% of a transaction's memory. FIPS 206 is still a draft, and its final hash-to-point may differ in detail from round 3.
- **Classical parts.** The collateral input and its Ed25519 witness are classical, but collateral is only taken if the script fails. A classical stake key on the address could have its rewards withdrawn by a quantum attacker; use none or a script stake credential if that matters.
- **Signing.** The Python reference signer used for the tests isn't hardened (not constant-time). Real use needs a hardened Falcon signer. CIP-0206, which proposes the post-quantum signature builtins, leaves Falcon out for now because FIPS 206 is still a draft and Falcon signing uses floating point.
- **Not yet run on a testnet,** and not audited.

## Reproduce

Python 3 with `pycryptodome`, ZKNox's ETHFALCON Python reference (for signing test vectors), and `uplc-judge` from https://github.com/Ryun1/improve.blue (`challenges/plutus-slh-dsa/judge`).

```
git clone https://github.com/ZKNoxHQ/ETHFALCON
```
```
python3 onchain/gen_wallet.py
```
```
python3 onchain/gen_wallet.py onchain/falcon512_shake256.uplc onchain/falcon_wallet_shake256.uplc
```
```
python3 tests/check_builder.py
```
```
ETHFALCON_PYTHONREF=ETHFALCON/pythonref python3 tests/make_vectors.py keccak
```
```
ETHFALCON_PYTHONREF=ETHFALCON/pythonref python3 tests/make_vectors.py shake256
```
```
uplc-judge import onchain/falcon_wallet.uplc --out falcon_wallet.flat.hex
```
```
uplc-judge eval --program falcon_wallet.flat.hex --cases tests/cases.json > tests/result.json
```
```
python3 tests/score.py tests/result.json tests/expected.json
```

For the standard variant, use `onchain/falcon_wallet_shake256.uplc` and `tests/shake256/`. The cases pass the wallet's key first, then the ScriptContext. Making new vectors makes new keys, so the judge's figures move slightly from run to run.

## Layout

- `onchain/gen_wallet.py`: generates the validator around a plutus-falcon verifier.
- `onchain/falcon512.uplc`, `onchain/falcon512_shake256.uplc`: the verifiers, copied from plutus-falcon.
- `onchain/falcon_wallet*.uplc`, `*.flat.hex`: the generated validators, unapplied.
- `offchain/pdata.py`, `offchain/context.py`: Plutus Data codec, the signed message, and ScriptContext building.
- `tests/`: vector generation, the Falcon model, the builder check, cases, expected results and judge output (`tests/shake256/` for the standard variant).

## Credits and sources

- **plutus-falcon** (cardanochest): the Falcon-512 verifiers wrapped here.
- **ZKNox (Renaud Dubois, Simon Masson and team):** ETHFALCON, the Keccak-PRNG hash-to-point, and the Python reference used to sign the test vectors: https://github.com/ZKNoxHQ/ETHFALCON
- **Thomas Prest:** the original falcon.py that ZKNox's Python reference is built on (MIT).
- **EIP-8052 authors** (Renaud Dubois, Simon Masson, Antonio Sanso, Marius van der Wijden, Kevaundray Wedderburn, Zhenfei Zhang, Nicolas Consigny): the Falcon precompile, which defines the Keccak-PRNG variant: https://eips.ethereum.org/EIPS/eip-8052
- **Falcon team** (Fouque, Hoffstein, Kirchner, Lyubashevsky, Pornin, Prest, Ricosset, Seiler, Whyte, Zhang) and **NIST** (FIPS 206 draft, FN-DSA).
- **HarmonicLabs/winternitz-vault:** the first Winternitz vault on Cardano. It signs the serialised inputs and outputs instead of the transaction id, the approach this repository also takes: https://github.com/HarmonicLabs/winternitz-vault
- **Signed intents and domain separation:** the Cardano Developer Portal's guidance on signature domain separation.
- **Ryun1 / improve.blue:** the `uplc-judge` and its pinned cost model.
- **This repository:** cardanochest (BIKES stake pool), author. Research, code and measurements were done with Claude (Anthropic) as an AI assistant.

## License

Apache-2.0.
