# chlohen-v2-verify

An independent verifier for **ChloHen-PQ Sign v2** approval statements, written from the draft spec
(`CHLOHEN-PQ-SIGN-V2.md` in [bllangozi-ccc/rosebyte PR #1](https://github.com/bllangozi-ccc/rosebyte/pull/1),
reviewed at `6ef1c58`) and not from the reference code. Its job is to check the reference verifier's
test vectors: if two implementations written separately give the same result and the same error code for
every case, the spec is clear enough.

Keyless: it verifies signatures only. It never creates, stores or asks for a key or seed phrase.

## Run

```
python3 -m venv .venv && .venv/bin/pip install cryptography==50.0.2 pytest==8.4.2
.venv/bin/python -m pytest -q                                     # 119 tests
.venv/bin/python -m chv2 vectors chlohen-pq-sign-v2.json          # run a vector file (§7 format)
```

## What it checks

- `verify_lone(sig, trusted=, expect_sha256=, network=, now=, chain=)`: one signature, in the spec's
  lone-signature order. v1 signatures are accepted here, as the spec allows.
- `verify_bundle(bundle, policy, expect_sha256=, network=, now=, chain=, ledger=)`: K-of-N approval, steps
  1 to 17 of §5 in order, the first failure reported with its §6 code.
- `FixtureChain` reads recorded real blocks and recomputes every hash from its 1487-byte header before using
  it. `RpcChain` asks your own Zebra or zcashd node (`getblockcount`, `getblockhash`).
- `MemoryLedger` and `SqliteLedger`: one atomic check-and-insert per approval, written only after every other
  check has passed.
- `extras=True` turns on the changes we proposed in review, which the draft does not state yet: outside signers
  are skipped before the same-statement check, and `not_after` earlier than `time` is refused. It is off by default,
  so results match the draft as written.

## Cross-checks so far

- All three v1 signatures and the v1 policy in the reference vectors (`chlohen-pq-sign-v1.json`) verify with this
  code. The message bytes and fingerprints were written separately and agree.
- The chain fixtures recompute: every hash, every link, both genesis blocks.
- Every negative case listed in §7 is a test here, built on the real fixture blocks.

## Gaps found while building (for the spec)

1. **v2 bundle format name.** The draft says "the bundle's format is valid" but names no v2 format.
   This code accepts `chlohen-pq-bundle-1`.
2. **Steps 13 and 14: per signature or per step?** If one signature has a substituted key and a later one a bad
   ML-DSA signature, the code you get depends on whether you run 13 then 14 for each signature, or 13 for all
   signatures first. This code goes signature by signature.
3. **A non-object entry in `signatures`.** It could be `mixed-statements` (step 12) or `not-a-signature`
   (step 14). Step 12 runs first, so this code says `mixed-statements`.
4. **"Characters" in label and purpose.** Python counts code points, but JavaScript `.length` counts UTF-16
   units, so 300 rocket emoji are 300 in one and 600 in the other. This code counts code points.
5. **Network ids for other chains.** "Their own prefix" has no grammar yet. This code accepts
   `[a-z][a-z0-9-]*:` followed by 32 lower-case hex characters.
6. **Order inside step 1.** This code checks the file's shape, then the id, then the fingerprints, then sorting and
   the threshold.
7. **Unknown height needs a tip inside the window.** `window` is at most 100000, so an anchor at height 500 with
   tip 280001 is always `anchor-too-old`. A vector for "chain view doesn't know the height" needs a tip such
   as 100400.
8. **v1 bundles when v1 is allowed.** Which v2 steps still apply? This code checks content and signatures only.

## Licence

Apache-2.0, the same as ChloHen-PQ.
