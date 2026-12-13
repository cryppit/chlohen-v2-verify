# chlohen-v2-verify

An independent verifier for **ChloHen-PQ Sign v2** approval statements, written from the draft spec
(`CHLOHEN-PQ-SIGN-V2.md` in [bllangozi-ccc/rosebyte PR #1](https://github.com/bllangozi-ccc/rosebyte/pull/1),
**revision 2** of 13 December 2026, at `74f393b`) and not from the reference code. Its job is to check the reference
verifier's test vectors: if two implementations written separately give the same result and the same error code
for every case, the spec is clear enough.

Keyless: it verifies signatures only. It never creates, stores or asks for a key or seed phrase.

## Run

```
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q                                                  # 196 tests
.venv/bin/python -m chv2 vectors chlohen-pq-sign-v2.json --fixtures chain/     # run the vectors, list differences
.venv/bin/python -m chv2 conformance chlohen-pq-sign-v2.json --fixtures chain/ --out chv2.jsonl
```

`--fixtures` is the folder holding the chain fixture files the vectors name (`test-vectors/chlohen-pq/chain/` in
rosebyte). The conformance report is in the format `chlohen-pq-sign-v2-conformance-1` of the reference conformance
kit, so it can be compared case by case with the reference implementations.

## What it checks

- `parse(text)`: strict parsing (§2) with its own hand-written parser, not `json.loads`. `bad-json` for anything that
  is not valid JSON or is not an object at the top, a byte-order mark, NaN/Infinity, or nesting deeper than 64;
  `non-canonical` for a duplicate key at any depth, a number not written as `0` or `[1-9][0-9]*`, or an escaped lone
  surrogate. Validity is decided first, over the whole file.
- `canon(value)`: canonical JSON, with U+007F escaped as revision 2 requires.
- `verify_bundle_text(policy_text, bundle_text, …)` and `verify_bundle(bundle, policy, expect_sha256=, network=,
  now=, chain=, ledger=, allow_v1=, max_lifetime=)`: K-of-N approval, steps 0 to 18 of §7 in order (and §7.E for v1
  bundles when allowed), the first failure reported with its §11 code. Entries outside the policy are skipped;
  candidates are checked one entry at a time; the ML-DSA context is `chlohen-pq-sign/v2`.
- `verify_lone_text(text, …)` and `verify_lone(sig, trusted=, expect_sha256=, network=, now=, chain=)`: one
  signature in the §7.F order. v1 signatures are accepted here, as the spec allows.
- `FixtureChain` reads recorded real blocks and recomputes every hash from its 1487-byte header before using
  it. `RpcChain` asks your own Zebra or zcashd node (`getblockcount`, `getblockhash`).
- `MemoryLedger` and `SqliteLedger`: one atomic check-and-insert per approval, keyed `policy hash:nonce`, written
  only after every other check has passed.

## Cross-checks so far

- **Revision 2 vectors: 111 of 111 cases give the expected result** (vectors SHA-256 `f07b90a2…061f`, rosebyte PR #3 at
  `3c55246`), confirmed with the reference kit's `conformance.py compare`.
- All three v1 signatures and the v1 policy in the v1 reference vectors (`chlohen-pq-sign-v1.json`) verify with this
  code. The message bytes and fingerprints were written separately and agree.
- The chain fixtures recompute: every hash, every link, both genesis blocks, including the NU8-era Testnet blocks.

## Revision 2 settled the gaps we found while building

Bundle format name, per-entry checking order, non-object entries, code points, network id grammar, the order inside
step 1, the unknown-height vector and v1 bundles are all specified now (spec §10). Our earlier `extras` switch is gone:
both changes it held are in the spec.

## Still open in revision 2 (our choices, not covered by any vector)

1. **A candidate entry whose `format` is not `chlohen-pq-signature-1`.** Step 15 says "exactly the six fields". This
   code also requires the `format` value and says `not-a-signature`.
2. **A policy signer with another suite, or a public key of the wrong length.** Step 1 says "format known, lengths and
   hex valid". This code says `bad-policy` for a suite other than `ml-dsa-65` and for a key that is not 1952 bytes.
3. **A v1 bundle carrying a v2 statement when v1 is allowed.** This code says `bad-statement`.
4. **The vector inputs.** `trusted` can be one key as a string, and a lone signature's success is `{"ok": true}` with
   no `signed_by`. Neither is described in the conformance kit's README.

## Licence

Apache-2.0, the same as ChloHen-PQ.
