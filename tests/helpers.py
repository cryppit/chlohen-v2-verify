"""Test-only helpers: deterministic test keys and signature files. Never used by the verifier."""
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa

from chv2.statement import CONTEXT, fingerprint, message
from chv2.strictjson import canon

FIX = Path(__file__).parent.parent / "fixtures"
V1 = json.loads((FIX / "chlohen-pq-sign-v1.json").read_text())
TESTNET = "zcash:05a60a92d99d85997cce3b87616c089f"
MAINNET = "zcash:00040fe8ec8471911baa1db1266ea15d"
NOW = 1765600000


class Key:
    """An ML-DSA-65 key from a fixed test seed (label → seed), so test keys are reproducible."""

    def __init__(self, label):
        self.sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(hashlib.sha256(b"chv2-test|" + label.encode()).digest())
        self.pk = self.sk.public_key().public_bytes_raw()
        self.fp = fingerprint(self.pk, "ml-dsa-65")

    def sign(self, st, suite="ml-dsa-65", context=None):
        ctx = CONTEXT[st["v"]] if context is None else context
        return {"format": "chlohen-pq-signature-1", "suite": suite, "signer": self.fp, "public": self.pk.hex(),
                "statement": st, "sig": self.sk.sign(message(st, suite, self.fp), ctx).hex()}


def statement_v2(**over):
    st = {"v": 2, "sha256": hashlib.sha256(b"spend proposal 7").hexdigest(), "label": "spend-7",
          "purpose": "approve", "time": NOW - 60, "nonce": "5a" * 16, "policy": "", "network": TESTNET,
          "not_after": NOW + 3600, "anchor": None}
    st.update(over)
    return st


def policy_hash(policy):
    return hashlib.sha256(canon({k: v for k, v in policy.items() if k != "id"})).hexdigest()


def make_policy(keys, need, name="Test: 2 of 3"):
    signers = sorted(({"key": k.fp, "suite": "ml-dsa-65", "public": k.pk.hex()} for k in keys), key=lambda s: s["key"])
    body = {"format": "chlohen-pq-policy-1", "name": name, "need": need, "signers": signers}
    return body | {"id": policy_hash(body)[:32]}


def make_bundle(policy, sigs, statement=None):
    return {"format": "chlohen-pq-bundle-2", "policy": policy_hash(policy),
            "statement": statement if statement is not None else sigs[0]["statement"], "signatures": list(sigs)}
