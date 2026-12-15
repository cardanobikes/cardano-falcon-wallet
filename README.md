# cardano-falcon-wallet

**Newest: [v5, standard encodings](#v5-standard-encodings)** (domain tag `BIKES/falcon-wallet/v5`, 15 December 2026): v3's wallet around plutus-falcon's new verifiers, with the standard 897-byte key and 666-byte signature. A spend's signature check costs 0.59-0.66 ADA with standard SHAKE256 Falcon (1.33 ADA in v3) and 0.17-0.18 ADA with ETHFALCON's hash (0.57 ADA in v3). Measured with the judge; not yet run on preprod.

**Current version on preprod: [v3, the BIKES wallet](#v3-the-bikes-wallet)** (domain tag `BIKES/falcon-wallet/v3`), run on preprod on 10 December 2026. **[v4](#v4-gated-on-the-quantum-canary)** (`BIKES/falcon-wallet/v4`, preprod 11 December 2026) adds an Ed25519 path that works only while the BIKES quantum canary is unclaimed: a spend on it cost 0.268 tADA against 1.019 on the Falcon path. Use v3 for a wallet that should never have a classical path. v1 and v2 below are unchanged.

A post-quantum wallet for Cardano with a reusable address, working today with no new builtins. Funds sit at a Plutus V3 script tied to one Falcon-512 key and are spent with a Falcon signature. Falcon is a many-time signature scheme, so the same address receives and spends again and again, unlike a one-time-key vault. It wraps the verifiers from [plutus-falcon](https://github.com/cardanobikes/plutus-falcon).

| Variant | Execution per spend | CPU | Memory | Script with key |
|---|---|---|---|---|
| **ETHFALCON hash-to-point (Keccak-PRNG)** | **0.566 ADA** | 3.70B (37%) | 5.18M (**31%**) | 4,370 bytes |
| Standard Falcon-512 (SHAKE256) | 1.327 ADA | 7.06B (71%) | 14.17M (**86%**) | 5,221 bytes |
| **Standard Falcon-512 (SHAKE256), v5, standard encodings** | **0.590-0.656 ADA** | 2.94-3.22B (29-32%) | 6.56-7.34M (**40-45%**) | 5,679 bytes |
| **ETHFALCON hash-to-point, v5, standard encodings** | **0.172-0.185 ADA** | 1.13-1.19B (11-12%) | 1.56-1.72M (**9-10%**) | 4,475 bytes |

The first two rows are v1 (the v2 to v4 checks cost the same); the v5 rows are runs that check the signature, over the 7 such runs in each variant's tests. All were measured with full ScriptContexts on improve.blue's `uplc-judge` and its pinned PV11 cost model; percentages are of one transaction's limits. On Cardano's preprod testnet, a whole spend cost 0.94 ADA in fees with the ETHFALCON variant and 1.73 ADA with the standard one (below). In v1 to v4 the standard variant works, but leaves too little memory for any other script in the same transaction; v5's check leaves more than half of it.

**v2** makes the same Falcon key the wallet's stake credential and DRep credential too, and also signs the fee and the validity range. On preprod it registered, delegated, withdrew, voted and deregistered, in three transactions of about 0.95 ADA each ([below](#v2-one-key-for-spending-stake-and-drep)).

Not audited. The keys in the test vectors are fresh test keys whose secret halves weren't kept.

## How it works

| | |
|---|---|
| Script | `wallet(pk)(ctx)`, hand-written UPLC, parameterized by the wallet's packed Falcon-512 public key (2,560 bytes). Each wallet is its own script |
| Address | The wallet script as payment credential, with any stake credential |
| Datum | None needed |
| Redeemer | On the wallet's first input in the transaction: the packed signature (2,600 bytes). On its other inputs: anything, such as an empty byte string |
| Signed message | `blake2b_256("cardanochest/falcon-wallet/v1" ‖ serialiseData(input references) ‖ serialiseData(outputs))` |

- **What gets signed.** The validator rebuilds the message from its ScriptContext: every input reference (unique and spent once, so a signature can't be replayed) and every output (so nobody can redirect the funds or add an output). It can't be the transaction id: the body commits to the redeemer through `script_data_hash`, and the redeemer carries the signature. The message has the same shape as in [cardano-pq-vault](https://github.com/cardanobikes/cardano-pq-vault) and [cardano-passkey-wallet](https://github.com/cardanobikes/cardano-passkey-wallet), with its own domain tag.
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

## On preprod

Both variants made real spends on Cardano's preprod testnet on 9 December 2026. Each transaction was built with cardano-cli. Its intent was read back from the transaction body and signed, and the finished transaction went through the ledger's own script evaluator before it was submitted. [Koios](https://preprod.koios.rest) reports every script as valid.

| Variant | Spend | Transaction | Fee | Execution used |
|---|---|---|---|---|
| ETHFALCON | Pay 10 tADA, change back to the same address | [db4e6634…](https://preprod.cardanoscan.io/transaction/db4e663469570cd117b8c937d55046a79eae0fd3a2944085a27673a8078389bd) | 939,763 | 565,701 |
| ETHFALCON | Merge that change with a second deposit | [c0c5079d…](https://preprod.cardanoscan.io/transaction/c0c5079d3731d9000a6afa0ec2ed0940cb6d01ce6607b8f90480a80942303200) | 946,034 | 564,651 + 2,786 |
| SHAKE256 | Pay 10 tADA, change back to the same address | [6e0e2fc3…](https://preprod.cardanoscan.io/transaction/6e0e2fc3dc5abdc1d8a105cc5918ce265079066d025e62500da62c2fc2095fbc) | 1,729,816 | 1,323,569 |
| SHAKE256 | Merge that change with a second deposit | [5722006d…](https://preprod.cardanoscan.io/transaction/5722006d911652d8b472c2068c1874e1944ba732fc8a179dfc77d9e61754d304) | 1,741,818 | 1,320,535 + 2,786 |

Amounts in lovelace; the second figure in a merge is the input that defers to the first. Each merge spends the payment's change, so the same key signed twice from the same address. The ledger's execution costs match the judge's to within 1%. A second, independent run with its own keys and tooling landed too, for each variant a payment from two deposits and a second spend from the same address: ETHFALCON [06bd6270…](https://preprod.cardanoscan.io/transaction/06bd6270642850a1616ebb1889a9fd405cdb97f344e5cd8ee0f78d585715e99a) (936,973) and [8701a841…](https://preprod.cardanoscan.io/transaction/8701a841b59a7091be41095b9e8aabcb59933f59cd89bda23c52a5482e58739f) (926,450), SHAKE256 [a3734f4b…](https://preprod.cardanoscan.io/transaction/a3734f4bfc435af3085142cdf6fcec64a98694878fd8265d1df981870956f720) (1,709,595) and [d310f6cb…](https://preprod.cardanoscan.io/transaction/d310f6cb936134bcd957c7861951f3314e6acd72aecf3f0870ab25386103bfa5) (1,702,245).

Where the ETHFALCON payment's fee went:

| Part | Lovelace |
|---|---|
| Size: 155,381 + 44 × 3,095 bytes | 291,561 |
| Execution, at the declared budget (3% over what it used) | 582,607 |
| Reference script: 15 × 4,373 bytes | 65,595 |
| **Total** | **939,763** |

Each wallet deploys its own reference script once, a refundable deposit of roughly 20 ADA (ETHFALCON) or 24 ADA (SHAKE256), or it includes the script in every spend. Wallet scripts: ETHFALCON `68074bd67e4c0f014082f53d4b72b6f9b33306e8eb3744ba5a686bb3`, SHAKE256 `6af45c247068dd617bbe54ff53ee3f8febe87de544e4e0c6e3ebd94e`. The harness and a full record of the run are in [post-quantum-cardano/preprod](https://github.com/cardanobikes/post-quantum-cardano/tree/main/preprod).

## v2: one key for spending, stake and DRep

`onchain/falcon_wallet_v2.uplc` (and `falcon_wallet_v2_shake256.uplc`) carries the same logic as [cardano-slh-dsa-wallet's v2](https://github.com/cardanobikes/cardano-slh-dsa-wallet#v2-one-post-quantum-key-for-spending-stake-and-drep), around the Falcon verifier:

- **One script for every credential.** The script hash is the wallet's payment, stake and DRep credential. It runs for spending, withdrawals, certificates and votes, and refuses minting and proposing.
- **Signed message:**

  `blake2b_256("cardanochest/falcon-wallet/v2" ‖ serialiseData([input refs, outputs, fee, mint, certificates, withdrawals, validity range, votes, proposals, treasury donation]))`

  The fields are TxInfo fields in TxInfo order. Certificates, withdrawals, votes, the fee and the validity range are covered.
- **One signature check per transaction.**
  - If the transaction spends from the wallet, the wallet's first input checks the signature.
  - Otherwise the first entry in the transaction's redeemers whose credential is the wallet's checks it.
  - Every other run defers, for 6.8–13.2M CPU.
- **The budget is declared before signing**, because the fee is signed. Falcon's check barely varies with the signature: 3.68–3.74B CPU and 5.14–5.25M memory over 20 signatures on the ledger. So v2 declares 3.8B and 5.35M. A signature that doesn't fit is redone with the fee 1 lovelace higher.

### v2 on preprod

On 9 December 2026, the ETHFALCON variant did the whole cycle in three transactions. Fees and deposits were paid by a separate funding key, except in the last transaction, which the wallet paid itself. [Koios](https://preprod.koios.rest) reports every script as valid.

| Transaction | Run that checks the signature | Block | Fee | Execution used |
|---|---|---|---|---|
| Register the stake credential, delegate to a pool, register as a DRep, delegate the wallet's votes to it | Certificate 0 | 5,510,251 | 966,163 | 3.74B CPU, 5.21M memory (570,227); three certificates defer (2,779 each) |
| Withdraw 0 and vote Abstain on an InfoAction as the DRep | Withdrawal | 5,510,252 | 952,190 | 3.72B, 5.20M (568,464); the vote defers (2,476) |
| Spend 100 tADA, retire the DRep, deregister (502 tADA of deposits back) | Wallet input | 5,510,253 | 955,568 | 3.72B, 5.20M (568,391); two certificates defer (1,558 each) |

Amounts in lovelace. All three carried a validity range inside the signed message.

Transactions:
- Certificates: [57c4de98…](https://preprod.cardanoscan.io/transaction/57c4de98095d67e0e9ec529047c4e878cd7dae35d199eda9f3f738ea925a2053)
- Withdraw and vote: [a118db14…](https://preprod.cardanoscan.io/transaction/a118db14abd08df0bdc2cdddddac515bc0fc4aeddbb458b24ba9ff84a2fefa27)
- Spend and deregister: [27f696cb…](https://preprod.cardanoscan.io/transaction/27f696cbfb0b2ef8bca9321f5bb7da352c2b3fddf1a330035546de361674294f)
- Setup (reference script, 100 tADA to the wallet; funding key): [c075c0bc…](https://preprod.cardanoscan.io/transaction/c075c0bcf66b71c6a1e17221f06c64befda9a49f0d8e70813f6257dde6c356c1)

Koios records the vote: DRep `drep1ydccnl2xkqmu3veaerdm5na8hjjyqj5j34vzpwnut8zv5dscavf23`, Abstain, on `gov_action1cpu6ve8p4qshvwg6rfjgp07qcmpw7pshczhspuunsv672l6fxtssqhntw0k`. Afterwards the node shows neither the stake address nor the DRep. The online evaluator's costs matched the offline ones exactly.

The v2 script is `7189fd46b037c8b33dc8dbba4fa7bca4404a928d5820ba7c59c4ca36` (4,649 bytes with its key). Its addresses:
- wallet: `addr_test1xpccnl2xkqmu3veaerdm5na8hjjyqj5j34vzpwnut8zv5dn33875dvphezenmjxmhf86009ygp9f9r2cyza8ckwyegmqpvr03q`
- stake: `stake_test17pccnl2xkqmu3veaerdm5na8hjjyqj5j34vzpwnut8zv5dszx2smy`

It uses the same Falcon key as the v1 wallet; the domain tags keep their signatures apart. The harness is `preprod/cw2.py` in [post-quantum-cardano](https://github.com/cardanobikes/post-quantum-cardano/tree/main/preprod) (`live-compact falcon2`).

### v2 tests

`tests/make_vectors_v2.py` builds the same 28 cases as the SLH-DSA wallet's v2, for each variant. They use fresh Falcon keys and a Python model of the validator, and the judge agrees with the model on all 28 for both variants.
- **Each purpose checks and defers.** A payment, certificates, a withdrawal, a vote and a spend that deregisters are accepted.
- **Rejected:** a tampered signature, another key, a v1 signature, and a changed fee, validity range, withdrawal, donation, pool or vote.
- **Refused:** minting and proposing.

| Variant | Script | A run that checks: CPU | Memory | Execution fee |
|---|---|---|---|---|
| ETHFALCON | 1,988 bytes | 3.70–3.73B | 5.17–5.22M | 0.565–0.570 ADA |
| SHAKE256 | 2,839 bytes | 7.04–7.08B | 14.12–14.16M (86%) | 1.323–1.328 ADA |

A run that defers costs 6.8–13.2M CPU. Script sizes are without the key.

## v3: the BIKES wallet

v3 is v2 with the BIKES domain tag, `BIKES/falcon-wallet/v3`. The logic, the costs and the rules are v2's; the script hash is new, and a v2 signature doesn't verify under v3 (test case `pay-v2-signature`). v1 and v2 stay as they are, so their preprod wallets and test vectors still check.

- **Signed message:** `blake2b_256("BIKES/falcon-wallet/v3" ‖ serialiseData([input refs, outputs, fee, mint, certificates, withdrawals, validity range, votes, proposals, treasury donation]))`
- **Script:** `onchain/falcon_wallet_v3.uplc` and `onchain/falcon_wallet_v3_shake256.uplc`, generated by `onchain/gen_wallet_v3.py`.
- **Tests:** `tests/make_vectors_v3.py` builds v2's 28 cases plus `pay-v2-signature`. The judge agrees with the model on all 29, for both variants. A payment's checking run: 3.72B CPU, 5.20M memory, 0.569 ADA (ETHFALCON); 7.06B, 14.15M, 1.325 ADA (SHAKE256).

### v3 on preprod (10 December 2026)

The same cycle as v2, with a new key. [Koios](https://preprod.koios.rest) reports every script as valid.

| Transaction | Run that checks | Block | Fee | Execution used |
|---|---|---|---|---|
| Register the stake credential, delegate to a pool, register as a DRep, delegate the wallet's votes to it | Certificate 0 | 5,513,453 | 965,882 | 3.72B CPU, 5.18M memory (566,682); 3 runs defer (2,779) |
| Withdraw 0 and vote Abstain on an InfoAction as the DRep | Withdrawal | 5,513,457 | 951,909 | 3.69B CPU, 5.14M memory (562,537); 1 run defers (2,476) |
| Spend 100 tADA, retire the DRep, deregister (502 tADA of deposits back) | Wallet input | 5,513,460 | 955,463 | 3.71B CPU, 5.18M memory (566,281); 2 runs defer (1,558) |

Amounts in lovelace.

Transactions:
- Setup (reference script, 100 tADA to the wallet; funding key): [e307c77c…](https://preprod.cardanoscan.io/transaction/e307c77c7adab69e970777674a71247cb82faef5ae3d3f39374766c52a7e810c)
- Certificates: [42f4d6ff…](https://preprod.cardanoscan.io/transaction/42f4d6ff16396b74e5f44a7240fd15e9c652a29b9b36a5ef0453200da20414ea)
- Withdraw and vote: [b6d8a3bb…](https://preprod.cardanoscan.io/transaction/b6d8a3bb4a6f3acee833b1bc481a2065263e6ab7035a2f6132760e06f8cf1f38)
- Spend and deregister: [b91c5495…](https://preprod.cardanoscan.io/transaction/b91c5495c11992de66e5b785c581f27e2b239c69c4b6868f35e496dd23a253de)

The v3 script is `9c7f39fef1d71b076fa12d4649e055766f73722b4aa4d91e7a499460` (4,642 bytes with its key). Wallet address `addr_test1xzw87w0778t3kpm05yk5vj0q24mx7umj9d92fkg70fyegcyu0uulauwhrvrklgfdgey7q4tkdaehy2625nv3u7jfj3sqda6f78`, stake address `stake_test17zw87w0778t3kpm05yk5vj0q24mx7umj9d92fkg70fyegcqnpdz5u`. The harness is [post-quantum-cardano/preprod](https://github.com/cardanobikes/post-quantum-cardano/tree/main/preprod) (`cw3.py live-compact falcon3`).

Rebuild and check v3 (as for v2, with the v3 files):

```
python3 onchain/gen_wallet_v3.py
```
```
python3 onchain/gen_wallet_v3.py onchain/falcon512_shake256.uplc onchain/falcon_wallet_v3_shake256.uplc
```
```
ETHFALCON_PYTHONREF=ETHFALCON/pythonref python3 tests/make_vectors_v3.py keccak
```
```
uplc-judge import onchain/falcon_wallet_v3.uplc --out falcon_wallet_v3.flat.hex
```
```
uplc-judge eval --program falcon_wallet_v3.flat.hex --cases tests/cases_v3.json > tests/result_v3.json
```
```
python3 tests/score.py tests/result_v3.json tests/expected_v3.json
```

## v4: gated on the quantum canary

v4 is v3 with the domain tag `BIKES/falcon-wallet/v4` and a second way to authorize a transaction: an Ed25519 path that works only while the [BIKES quantum canary](https://github.com/cardanobikes/cardano-quantum-canary) is unclaimed. The Falcon path is v3's and always works. It is the same change as [cardano-slh-dsa-wallet's v4](https://github.com/cardanobikes/cardano-slh-dsa-wallet#v4-gated-on-the-quantum-canary).

- **Parameters:** the packed Falcon key (as before), then the canary's token policy and an owner key hash, each as Data bytes: `wallet_v4(pk)(canary)(owner)(ctx)`.
- **The checking run's redeemer picks the path:**
  - bytes: a packed Falcon-512 signature over the v4 intent, as in v3;
  - a constructor (`Classic` = `Constr 0 []`): the owner's key hash is among the required signers, so the ledger checks the owner's Ed25519 signature over the whole transaction body, and a reference input holds exactly one canary token (empty name);
  - anything else fails.
- **Why it closes:** the canary's token exists only while nobody has broken the canary's secp256k1 key. Claiming the canary burns it, so no reference input can show it any more, and only the Falcon path is left.
- **The trade-off:** someone who breaks Ed25519 without claiming the canary can use the `Classic` path. The canary catches only a breaker who would rather claim it (see its README).
- **Other runs** (other wallet inputs, certificates, withdrawals, votes) defer to the checking run as in v3. So `Classic` also covers staking and governance.
- **Scripts:** `onchain/falcon_wallet_v4.uplc` (ETHFALCON) and `onchain/falcon_wallet_v4_shake256.uplc`, generated by `onchain/gen_wallet_v4.py`: 2,272 and 3,123 bytes before the parameters (v3 1,981 and 2,832). v3 generates the same bytes as before.
- **Tests:** `tests/make_vectors_v4.py` builds 46 cases for each variant, with fresh Falcon keys: v3's 29 re-signed under the v4 tag, plus:
  - `pay-v3-signature`;
  - 15 for the `Classic` path: accepted with the canary and the owner, also for a certificate, a withdrawal and with other signers and reference inputs; refused without the canary, with another policy's token, a quantity of 2, another token name, without the owner, and with an integer, a list or empty bytes as the redeemer;
  - a Falcon spend with the canary shown, which the signature still decides.

  The judge agrees with the model on all 46, in both variants.

```
python3 onchain/gen_wallet_v4.py
```
```
python3 onchain/gen_wallet_v4.py onchain/falcon512_shake256.uplc onchain/falcon_wallet_v4_shake256.uplc
```
```
ETHFALCON_PYTHONREF=ETHFALCON/pythonref python3 tests/make_vectors_v4.py keccak
```
```
uplc-judge import onchain/falcon_wallet_v4.uplc --out falcon_wallet_v4.flat.hex
```
```
uplc-judge eval --program falcon_wallet_v4.flat.hex --cases tests/cases_v4.json > tests/result_v4.json
```
```
python3 tests/score.py tests/result_v4.json tests/expected_v4.json
```

The ETHFALCON reference needs `polyntt` on `PYTHONPATH` (from ZKNox's NTT repository). For the standard variant, use `falcon_wallet_v4_shake256` and `tests/shake256/`.

| Check (judge) | CPU | Memory | Execution |
|---|---|---|---|
| Falcon payment, checking run (ETHFALCON) | 3.72B | 5.19M | 567,667 |
| Falcon payment, checking run (SHAKE256) | 7.08B | 14.19M | 1,329,478 |
| `Classic` payment, checking run | 25M | 52K | 4,782 |
| `Classic`, another wallet input | 14M | 30K | 2,777 |

### v4 on preprod (11 December 2026)

The ETHFALCON variant, with a new Falcon key, the canary v2's policy (`742cfbac…`, the real canary, unclaimed) and the funding key's hash as owner. Script `2f1fdbc5723a4c4cdd249eaa008a45f39227b6be05b7e5d782443df8` (4,998 bytes with its parameters), wallet address `addr_test1xqh3lk79wgaycnxayj025qy2gheeyfakhczm0ewhsfzrm7p0rldu2u36f3xd6fy74gqg530njgnmd0s9klja0qjy8huqa9932k`. Every transaction was run through the node's evaluator before it was signed.

| Transaction | Path | Fee | Execution used |
|---|---|---|---|
| Setup: reference script, 100 tADA to the wallet (no script runs) | none | 393,729 | |
| Pay 10 tADA, the canary UTxO as a reference input and the owner as a required signer | `Classic` | 268,222 | 25M CPU, 52K memory (4,782) |
| Pay 10 tADA from the change | Falcon | 1,019,137 | 3.69B CPU, 5.13M memory (562,325) |

Amounts in lovelace. The Falcon spend's fee is set from the execution budget declared in the transaction (4.2B CPU, 6M memory), not from what the script used; a tighter declaration would have cut it. Transactions: setup [f864b0bb…](https://preprod.cardanoscan.io/transaction/f864b0bbf949d14f33c0a7f9e7bf1af6f4c730ab2a2c84f6346a56b0bc54e62a), `Classic` [f5e51426…](https://preprod.cardanoscan.io/transaction/f5e51426ed4990349a83896b40af99fd0ea995399e2e62f2fa410abe12a06650), Falcon [3cd081ef…](https://preprod.cardanoscan.io/transaction/3cd081ef848b062c173b1c1515d576d7af2f617bea6e89934967dd9611aa4378).

The node's evaluator refused two `Classic` spends of the remaining UTxO and nothing was submitted: one without the canary reference input, one without the owner as a required signer. The same transaction with both built, as a control. The harness is `fal4run.py` in [post-quantum-cardano/preprod](https://github.com/cardanobikes/post-quantum-cardano/tree/main/preprod), signing with ZKNox's ETHFALCON Python reference and checking each signature with `tests/falcon_model.py` first. The record is `2026-12-11-fal4.json` there.

## v5: standard encodings

v5 is v3's wallet around plutus-falcon's new verifiers, with the domain tag `BIKES/falcon-wallet/v5`. Both take Falcon's standard encodings:

- `falcon_wallet_v5_shake256`: standard Falcon-512 (round 3, SHAKE256 hash-to-point) with [plutus-falcon's standard verifier](https://github.com/cardanobikes/plutus-falcon/tree/main/standard) (`standard/`, the improve.blue plutus-falcon-512 record cardanobikes-greedy-20261215);
- `falcon_wallet_v5`: ETHFALCON's Keccak-PRNG hash-to-point with [plutus-falcon's ethfalcon-v4](https://github.com/cardanobikes/plutus-falcon/tree/main/ethfalcon-v4) (the same code with that hash on the `keccak_256` builtin).

v3's logic is unchanged: one script for payment, stake and DRep, one signature check per transaction, the same signed fields. v1 to v4 stay as they are, so their preprod wallets and test vectors still check.

- **Standard encodings.** The script parameter is the standard 897-byte public key (`0x09`, then 512 values of 14 bits, big-endian, as Data bytes), and the checking run's redeemer is the standard 666-byte padded signature (`0x39`, the 40-byte nonce, compressed s2 zero-padded to 625 bytes). Nothing is packed off-chain, and the verifiers apply the round-3 reference verifier's decoding checks. ZKNox's Python reference writes the signature's header byte as `0x29` (the NIST API's form). The standard variant takes `0x39`, so its signer rewrites that byte (test case `pay-header-0x29` shows `0x29` is refused there); the ETHFALCON variant takes `0x29` as it is and refuses `0x39` (`pay-header-0x39`).
- **Signed message:** `blake2b_256("BIKES/falcon-wallet/v5" || serialiseData([input refs, outputs, fee, mint, certificates, withdrawals, validity range, votes, proposals, treasury donation]))`. It is always 32 bytes, the standard verifier's cheapest case (one SHAKE256 block absorbed).
- **Cost, standard variant.** A checking run costs 2.94-3.22B CPU and 6.56-7.34M memory (40-45% of a transaction), 0.590-0.656 ADA: less than half of v3's 1.325 ADA with SHAKE256, and within about 15% of v3's ETHFALCON variant (0.569 ADA).
- **Cost, ETHFALCON variant.** A checking run costs 1.13-1.19B CPU and 1.56-1.72M memory (9-10%), 0.172-0.185 ADA: about a third of v3's 0.569 ADA.
- **Smaller transactions.** The signature is 666 bytes instead of 2,600, which saves about 0.085 ADA in transaction-size fees.
- **Whole spend, estimated:** about 0.95-1.0 ADA for a payment with the standard variant and about 0.45-0.5 ADA with the ETHFALCON one (execution at a declared budget 3% over use, about 1,150 bytes of transaction, and the reference-script fee for the script with its key). These are estimates from the judge's figures, not preprod runs; on preprod, v1's payments cost 1.73 ADA (SHAKE256) and 0.94 ADA (ETHFALCON).
- **Scripts:** generated by `onchain/gen_wallet_v5.py` from the verifiers copied from plutus-falcon. Each wallet's script hash depends on its key; the hashes below are for test key A of each variant's vectors.
  - `onchain/falcon_wallet_v5_shake256.uplc`, from `onchain/falcon512_standard.uplc` (`standard/falcon512_standard.uplc`): 4,742 bytes before the key, 5,679 with it; `6248e767726f2a4b9ff8a62c935113014e5c7dca6a74433b1efd4e7c`.
  - `onchain/falcon_wallet_v5.uplc`, from `onchain/falcon512_ethfalcon_v4.uplc` (`ethfalcon-v4/program.uplc`): 3,538 bytes before the key, 4,475 with it; `02e726592c38b467de923e9dc842b1e5d9a6b08f85d216b84b9045fb`.
- **Tests:** `tests/make_vectors_v5.py` builds 34 cases for each variant with two fresh keys: v3's 29 re-signed under the v5 tag, plus `pay-v3-signature` and `pay-v4-signature` (signatures over the same payment under the v3 and v4 tags, refused), `pay-nonce-flipped`, `pay-signature-665-bytes` and the other header byte. The judge agrees with the model on all 34, in both variants. The model is `tests/falcon_std_model.py`: plutus-falcon's `standard/uplc/fref.py`, with ETHFALCON's Keccak-PRNG hash-to-point and the `0x29` header for the ETHFALCON variant.

| Check (judge) | Standard: CPU, memory | Standard: execution (lovelace) | ETHFALCON: CPU, memory | ETHFALCON: execution (lovelace) |
|---|---|---|---|---|
| Payment, checking run | 3.21B, 7.26M (44%) | 650,140 | 1.16B, 1.62M (10%) | 177,663 |
| Register and delegate, certificate 0 checks | 2.95B, 6.61M (40%) | 594,078 | 1.15B, 1.60M (10%) | 175,181 |
| Withdrawal checks | 2.95B, 6.65M (40%) | 596,412 | 1.13B, 1.56M (9%) | 172,074 |
| Vote checks | 3.22B, 7.34M (45%) | 656,036 | 1.15B, 1.62M (10%) | 176,605 |
| A run that defers | 6.8-13.2M, 19-32K | 1,557-2,778 | the same | the same |

```
python3 onchain/gen_wallet_v5.py
```
```
ETHFALCON_PYTHONREF=ETHFALCON/pythonref python3 tests/make_vectors_v5.py
```
```
uplc-judge import onchain/falcon_wallet_v5_shake256.uplc --out falcon_wallet_v5_shake256.flat.hex
```
```
uplc-judge eval --program falcon_wallet_v5_shake256.flat.hex --cases tests/shake256/cases_v5.json > tests/shake256/result_v5.json
```
```
python3 tests/score.py tests/shake256/result_v5.json tests/shake256/expected_v5.json
```

The ETHFALCON variant:

```
python3 onchain/gen_wallet_v5.py onchain/falcon512_ethfalcon_v4.uplc onchain/falcon_wallet_v5.uplc
```
```
ETHFALCON_PYTHONREF=ETHFALCON/pythonref python3 tests/make_vectors_v5.py keccak
```
```
uplc-judge import onchain/falcon_wallet_v5.uplc --out falcon_wallet_v5.flat.hex
```
```
uplc-judge eval --program falcon_wallet_v5.flat.hex --cases tests/cases_v5.json > tests/result_v5.json
```
```
python3 tests/score.py tests/result_v5.json tests/expected_v5.json
```

`make_vectors_v5.py` needs `polyntt` on `PYTHONPATH` (ZKNox's NTT repository), like the earlier vector scripts. It makes new keys on every run, so the judge's figures move slightly; `tests/result_v5.json` and `tests/shake256/result_v5.json` are this run's.

## Choosing between the post-quantum wallets

| | cardano-pq-vault (WOTS+C) | cardano-falcon-wallet (ETHFALCON) | [cardano-slh-dsa-wallet](https://github.com/cardanobikes/cardano-slh-dsa-wallet) (SLH-DSA) |
|---|---|---|---|
| Standard | No NIST standard | FIPS 206 draft (variant hash) | FIPS 205, final |
| Security rests on | Hash functions | Lattices | Hash functions |
| Key use | One signature per key | Many signatures per key | Many signatures per key |
| Address | New address every spend | One address, reused | One address, reused |
| Execution per spend | 0.087 ADA | 0.566 ADA | 0.303 ADA |
| Whole spend on preprod | 0.38–0.39 ADA | 0.94 ADA | 0.89 ADA |
| Signer state | Must never reuse a key | Stateless | Stateless |
| Staking | Not possible | Any stake credential; v2 is its own stake and DRep credential | Any stake credential; v2 is its own stake and DRep credential |

## Limits

- **Hash-to-point.** The cheaper variant uses ETHFALCON's Keccak-PRNG hash-to-point from EIP-8052, not SHAKE256. The standard variant is included but needs 86% of a transaction's memory. FIPS 206 is still a draft, and its final hash-to-point may differ in detail from round 3.
- **Classical parts.** The collateral input and its Ed25519 witness are classical, but collateral is only taken if the script fails. A classical stake key on the address could have its rewards withdrawn by a quantum attacker; use none, or v2, which is its own stake credential.
- **Signing.** The Python reference signer used for the tests isn't hardened (not constant-time). Real use needs a hardened Falcon signer. CIP-0206, which proposes the post-quantum signature builtins, leaves Falcon out for now because FIPS 206 is still a draft and Falcon signing uses floating point.
- **What the signature doesn't cover (v1).** The v1 wallet signs input references and outputs only. Until a spend is confirmed, anyone who sees it can rebuild it under another transaction id, with their own collateral, another validity interval or added metadata, and the script still accepts it. This was shown on preprod for the SLH-DSA wallet, which signs the same message shape, and for cardano-pq-vault. The funds still go only where the outputs say. But:
  - the transaction id isn't fixed until the spend is confirmed;
  - a signed spend doesn't expire;
  - metadata isn't covered;
  - a transaction built on an unconfirmed parent must be signed again if the parent lands under another id.

  v2 (above) also signs the fee and validity range, which makes the signer's expiry binding; the SLH-DSA wallet's v2, which signs the same fields, was re-wrapped on preprod to show it ([results](https://github.com/cardanobikes/cardano-slh-dsa-wallet#what-the-signature-doesnt-cover)). The transaction id stays open, collateral and metadata stay unsigned.
- **Governance (v2).** A post-quantum DRep key protects that DRep's votes; delegators' own stake keys still decide where voting power points.
- **Not audited.** It has run on preprod (above), not on mainnet.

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

v2:

```
python3 onchain/gen_wallet_v2.py
```
```
python3 onchain/gen_wallet_v2.py onchain/falcon512_shake256.uplc onchain/falcon_wallet_v2_shake256.uplc
```
```
ETHFALCON_PYTHONREF=ETHFALCON/pythonref python3 tests/make_vectors_v2.py keccak
```
```
uplc-judge import onchain/falcon_wallet_v2.uplc --out falcon_wallet_v2.flat.hex
```
```
uplc-judge eval --program falcon_wallet_v2.flat.hex --cases tests/cases_v2.json > tests/result_v2.json
```
```
python3 tests/score.py tests/result_v2.json tests/expected_v2.json
```

For the standard variant, use `onchain/falcon_wallet_shake256.uplc` (v2: `falcon_wallet_v2_shake256.uplc`) and `tests/shake256/`. The cases pass the wallet's key first, then the ScriptContext. Making new vectors makes new keys, so the judge's figures move slightly from run to run.

## Layout

- `onchain/gen_wallet_v3.py`, `onchain/falcon_wallet_v3*.uplc`, `tests/make_vectors_v3.py`, `tests/*_v3.json`, `tests/shake256/*_v3.json`: v3, the BIKES wallet.
- `onchain/gen_wallet_v4.py`, `onchain/falcon_wallet_v4*.uplc`, `*.flat.hex`, `tests/make_vectors_v4.py`, `tests/*_v4.json`, `tests/shake256/*_v4.json`: v4, gated on the quantum canary.
- `onchain/gen_wallet_v5.py`, `onchain/falcon512_standard.uplc`, `onchain/falcon512_ethfalcon_v4.uplc`, `onchain/falcon_wallet_v5*.uplc`, `*.flat.hex`, `tests/make_vectors_v5.py`, `tests/falcon_std_model.py`, `tests/*_v5.json`, `tests/shake256/*_v5.json`: v5, standard encodings.
- `onchain/gen_wallet.py`: generates the validator around a plutus-falcon verifier.
- `onchain/falcon512.uplc`, `onchain/falcon512_shake256.uplc`: the verifiers, copied from plutus-falcon.
- `onchain/falcon_wallet*.uplc`, `*.flat.hex`: the generated validators, unapplied.
- `onchain/gen_wallet_v2.py`, `onchain/falcon_wallet_v2*.uplc`: v2, for spending, stake and DRep.
- `offchain/pdata.py`, `offchain/context.py`: Plutus Data codec, the signed message, and ScriptContext building.
- `tests/`: vector generation, the Falcon model, the builder check, cases, expected results and judge output (`tests/shake256/` for the standard variant; `*_v2` for v2).

## Credits and sources

- **plutus-falcon** (cardanobikes): the Falcon-512 verifiers wrapped here. v5's are in `standard/` and `ethfalcon-v4/`: the improve.blue plutus-falcon-512 record cardanobikes-greedy-20261215 and the same code with ETHFALCON's hash. The record builds on **ramosn**'s entries (ramosn-falcon-compact and earlier) and uses **maxalexweber1**'s Keccak-f[1600] engine (maxalexweber1-try14-20261214, plutus-ml-dsa-44); ethfalcon-v4 shares that code apart from the hash. improve.blue submissions are contributed under Apache-2.0; that code is used under the same licence, with this attribution.
- **ZKNox (Renaud Dubois, Simon Masson and team):** ETHFALCON, the Keccak-PRNG hash-to-point, and the Python reference used to sign the test vectors: https://github.com/ZKNoxHQ/ETHFALCON
- **Thomas Prest:** the original falcon.py that ZKNox's Python reference is built on (MIT).
- **EIP-8052 authors** (Renaud Dubois, Simon Masson, Antonio Sanso, Marius van der Wijden, Kevaundray Wedderburn, Zhenfei Zhang, Nicolas Consigny): the Falcon precompile, which defines the Keccak-PRNG variant: https://eips.ethereum.org/EIPS/eip-8052
- **Falcon team** (Fouque, Hoffstein, Kirchner, Lyubashevsky, Pornin, Prest, Ricosset, Seiler, Whyte, Zhang) and **NIST** (FIPS 206 draft, FN-DSA).
- **HarmonicLabs/winternitz-vault:** the first Winternitz vault on Cardano. It signs the serialised inputs and outputs instead of the transaction id, the approach this repository also takes: https://github.com/HarmonicLabs/winternitz-vault
- **Signed intents and domain separation:** the Cardano Developer Portal's guidance on signature domain separation.
- **Ryun1 / improve.blue:** the `uplc-judge` and its pinned cost model, and the plutus-falcon-512 challenge (its judge and Aiken baseline) where v5's verifier was made. **Minhcardanian** proposed that challenge.
- **IntersectMBO** `plutus-ledger-api`: the Plutus V3 ScriptContext, certificate and voter encodings v2 reads.
- **IntersectMBO** cardano-node and cardano-cli, **IOG**'s Mithril (which bootstrapped the preprod node) and **Koios** (an independent check that the preprod transactions landed with valid scripts, and the record of v2's vote).
- **This repository:** cardanobikes (BIKES stake pool), author. Research, code and measurements were done with Claude (Anthropic) as an AI assistant.

## License

Apache-2.0.
