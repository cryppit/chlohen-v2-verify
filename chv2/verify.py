"""ChloHen-PQ Sign v2 verifier, written independently from the draft spec (rosebyte PR #1 at 6ef1c58, §4-6).

Every check runs in the spec's order and the first failure is reported with its fixed code, so two
implementations should refuse the same input with the same code.
"""
import time as _time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

import hashlib

from .statement import HEX32, Refusal, check_v1, check_v2, fingerprint, is_uint, message
from .strictjson import StrictJSONError, canon

SIG_FORMAT = "chlohen-pq-signature-1"
POLICY_FORMAT = "chlohen-pq-policy-1"
# The draft does not name a v2 bundle format yet; v1's is the only one defined.
BUNDLE_FORMATS = {"chlohen-pq-bundle-1"}
SUITES = {"ml-dsa-65": (1952, 3309)}  # public key and signature lengths in bytes
SKEW = 300  # seconds a statement's time may run ahead of the verifier's clock


@dataclass
class Result:
    ok: bool
    code: str | None = None
    detail: str = ""
    signed_by: list = field(default_factory=list)
    statement: dict | None = None


def _bytes(v, n):
    if not isinstance(v, str):
        raise Refusal("damaged", "not hex")
    try:
        b = bytes.fromhex(v)
    except ValueError:
        raise Refusal("damaged", "not hex") from None
    if len(b) != n or b.hex() != v:  # also refuses upper-case hex
        raise Refusal("damaged", "wrong length")
    return b


def check_signature_format(sig):
    """Step 14 without ML-DSA: format, suite, lengths, fingerprint. Returns the public key bytes."""
    if not isinstance(sig, dict) or sig.get("format") != SIG_FORMAT:
        raise Refusal("not-a-signature")
    if sig.get("suite") not in SUITES:
        raise Refusal("unsupported-suite", str(sig.get("suite")))
    pk_len, sig_len = SUITES[sig["suite"]]
    pk = _bytes(sig.get("public"), pk_len)
    _bytes(sig.get("sig"), sig_len)
    if fingerprint(pk, sig["suite"]) != sig.get("signer"):
        raise Refusal("signer-mismatch")
    return pk


def check_mldsa(sig, pk):
    """Step 14, last part: the ML-DSA-65 check (FIPS 204, pure mode, empty context)."""
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(pk).verify(
            bytes.fromhex(sig["sig"]), message(sig["statement"], sig["suite"], sig["signer"]))
    except (InvalidSignature, ValueError):
        raise Refusal("bad-signature") from None


def check_context(st, network, now, chain):
    """Steps 8 to 11: network, time, expiry, anchor."""
    if st["network"] != network:
        raise Refusal("wrong-network", "statement is for %s, verifier is on %s" % (st["network"], network))
    if st["time"] > now + SKEW:
        raise Refusal("not-yet-valid")
    if st["not_after"] != 0 and now > st["not_after"]:
        raise Refusal("expired")
    a = st["anchor"]
    if a is None:
        return
    if chain is None:
        raise Refusal("anchor-unchecked", "the statement is anchored but no chain view was given")
    tip = chain.tip_height()
    if a["height"] > tip:
        raise Refusal("anchor-in-future", "height %d is above the tip %d" % (a["height"], tip))
    if tip - a["height"] > a["window"]:
        raise Refusal("anchor-too-old", "%d blocks behind the tip, window %d" % (tip - a["height"], a["window"]))
    known = chain.hash_at(a["height"])
    if known is None:
        raise Refusal("anchor-unchecked", "the chain view does not know height %d" % a["height"])
    if known != a["hash"]:
        raise Refusal("anchor-mismatch", "the chain has %s at height %d" % (known, a["height"]))


def verify_lone(sig, *, trusted=None, expect_sha256=None, network="none", now=None, chain=None, extras=False):
    """A single signature, checked in the spec's lone-signature order (§5, last list)."""
    now = int(_time.time()) if now is None else now
    try:
        pk = check_signature_format(sig)
        if trusted is not None and sig["signer"] not in set(trusted):
            raise Refusal("untrusted-key", sig["signer"])
        st = sig.get("statement")
        if isinstance(st, dict) and st.get("v") == 1 and not isinstance(st.get("v"), bool):
            check_v1(st)
        else:
            check_v2(st, extras=extras)
        check_mldsa(sig, pk)
        if expect_sha256 is not None and st["sha256"] != expect_sha256:
            raise Refusal("wrong-content")
        if st["v"] == 2:
            check_context(st, network, now, chain)
    except Refusal as r:
        return Result(False, r.code, r.detail)
    return Result(True, signed_by=[sig["signer"]], statement=st)


def _is_v1(st):
    return isinstance(st, dict) and st.get("v") == 1 and not isinstance(st.get("v"), bool)


def check_policy(p):
    """Step 1: the policy's format and id. bad-policy for a malformed file or an impossible threshold,
    policy-altered when the id or a key fingerprint does not match the contents."""
    if not isinstance(p, dict) or p.get("format") != POLICY_FORMAT or not isinstance(p.get("signers"), list) \
            or not is_uint(p.get("need")) or not isinstance(p.get("id"), str) or not isinstance(p.get("name"), str):
        raise Refusal("bad-policy", "not a ChloHen-PQ policy")
    for s in p["signers"]:
        if not isinstance(s, dict) or not all(isinstance(s.get(k), str) for k in ("key", "suite", "public")):
            raise Refusal("bad-policy", "a signer entry is malformed")
    body = {k: v for k, v in p.items() if k != "id"}
    try:
        if hashlib.sha256(canon(body)).hexdigest()[:32] != p["id"]:
            raise Refusal("policy-altered", "the policy id does not match its contents")
    except StrictJSONError as e:
        raise Refusal("bad-policy", str(e)) from None
    for s in p["signers"]:
        try:
            pk = bytes.fromhex(s["public"])
        except ValueError:
            raise Refusal("bad-policy", "a signer's public key is not hex") from None
        if fingerprint(pk, s["suite"]) != s["key"]:
            raise Refusal("policy-altered", "key %s does not match its public key" % s["key"])
    keys = [s["key"] for s in p["signers"]]
    if keys != sorted(set(keys)):
        raise Refusal("bad-policy", "signers must be sorted by key with no duplicates")
    if not 1 <= p["need"] <= len(keys) <= 64:
        raise Refusal("bad-policy", "the threshold is impossible")


def verify_bundle(bundle, policy, *, expect_sha256, network="none", now=None, chain=None, ledger=None,
                  allow_v1=False, extras=False):
    """K-of-N approval, checked in the draft's exact order (§5 A-D). extras=True applies the changes we
    proposed in review: outside signers are skipped before the same-statement check, and not_after < time
    is refused."""
    now = int(_time.time()) if now is None else now
    try:
        # A. Policy and request
        check_policy(policy)
        if expect_sha256 is None:
            raise Refusal("needs-content", "say what is being approved")
        if not isinstance(bundle, dict) or bundle.get("format") not in BUNDLE_FORMATS \
                or bundle.get("policy") != policy["id"] or not isinstance(bundle.get("signatures"), list):
            raise Refusal("wrong-policy", "the bundle is for a different policy")
        # B. Statement, checked once
        st = bundle.get("statement")
        v1 = _is_v1(st) and allow_v1
        if v1:
            check_v1(st)
        else:
            check_v2(st, extras=extras)
            if st["policy"] != policy["id"]:
                raise Refusal("wrong-policy", "the statement is for policy %s" % st["policy"])
            if st["not_after"] == 0:
                raise Refusal("no-expiry")
        if st["sha256"] != expect_sha256:
            raise Refusal("wrong-content")
        if not v1:
            check_context(st, network, now, chain)
        # C. Signatures, in bundle order
        allowed = {s["key"]: s for s in policy["signers"]}
        sigs = bundle["signatures"]
        if extras:
            sigs = [s for s in sigs if isinstance(s, dict) and s.get("signer") in allowed]
        want = canon(st)
        for s in sigs:
            try:
                same = isinstance(s, dict) and canon(s.get("statement")) == want
            except StrictJSONError:
                same = False
            if not same:
                raise Refusal("mixed-statements")
        ok = []
        for s in sigs:
            if s.get("signer") not in allowed:
                continue  # not in the policy: skipped, never counted
            if s.get("public") != allowed[s["signer"]]["public"]:
                raise Refusal("key-substitution", s["signer"])
            check_mldsa(s, check_signature_format(s))
            if s["signer"] not in ok:
                ok.append(s["signer"])
        # D. Result
        if len(ok) < policy["need"]:
            raise Refusal("below-threshold", "%d of %d" % (len(ok), policy["need"]))
        if ledger is not None and not v1 and not ledger.claim("%s:%s" % (policy["id"], st["nonce"])):
            raise Refusal("replay")
    except Refusal as r:
        return Result(False, r.code, r.detail)
    return Result(True, signed_by=ok, statement=st)
