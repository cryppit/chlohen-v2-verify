# Where these files come from

Copied unchanged from bllangozi-ccc/rosebyte (Apache-2.0) at commit 6ef1c587cd8783428dea6a250eb2a9527e7f1386,
examples/rba2-archive/test-vectors/chlohen-pq/:

- `chlohen-pq-sign-v1.json`: the reference v1 vector (test keys only, published by the author).
- `zcash-testnet.json`, `zcash-mainnet.json`: real block headers from the Zebra repository's test vectors.
  `chv2.chain.FixtureChain` recomputes every hash from its header before using it.
