"""ChloHen-PQ Sign v2 verifier, written independently from the draft spec (rosebyte, CHLOHEN-PQ-SIGN-V2.md,
revision 2 of 13 December 2026, §7). Not derived from the reference code.

Every check runs in the spec's order and the first failure is reported with its fixed code (§11), so two
implementations should refuse the same input with the same code.

verify_bundle_text / verify_lone_text take the files as text and start with strict parsing (§7 step 0, §2).
verify_bundle / verify_lone take already-parsed values and start at step 1.
"""
import hashlib
import time as _time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

from .statement import CONTEXT, HEX32, HEX64, Refusal, check_v1, check_v2, fingerprint, is_uint, message
from .strictjson import ParseRefusal, canon, parse

SIG_FORMAT = "chlohen-pq-signature-1"
SIG_FIELDS = {"format", "suite", "signer", "public", "statement", "sig"}
POLICY_FORMAT = "chlohen-pq-policy-1"
POLICY_FIELDS = {"format", "name", "need", "signers", "id"}
SIGNER_FIELDS = {"key", "suite", "public"}
BUNDLE_V1, BUNDLE_V2 = "chlohen-pq-bundle-1", "chlohen-pq-bundle-2"
BUNDLE_FIELDS = {"format", "policy", "statement", "signatures"}
MAX_ENTRIES = 256
SUITES = {"ml-dsa-65": (1952, 3309)}  # public key and signature lengths in bytes
SKEW = 300  # seconds a statement's time may run ahead of the verifier's clock
MAX_LIFETIME = 2_592_000  # default: 30 days (§6)


@dataclass
class Result:
    ok: bool
    code: str | None = None
    detail: str = ""
    signed_by: list = field(default_factory=list)
    statement: dict | None = None


def _is_hex(v, nbytes):
    """Lower-case hex of exactly nbytes bytes."""
    if not isinstance(v, str) or len(v) != 2 * nbytes:
        return False
    return all(c in "0123456789abcdef" for c in v)


def _version(st):
    return 1 if isinstance(st, dict) and st.get("v") == 1 and not isinstance(st.get("v"), bool) else 2


def check_mldsa(public_hex, sig_hex, st, suite, signer):
    """ML-DSA-65 (FIPS 204, pure mode) with the context of the statement's version."""
    v = _version(st)
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
            bytes.fromhex(sig_hex), message(st, suite, signer), CONTEXT[v])
    except (InvalidSignature, ValueError):
        raise Refusal("bad-signature") from None


# ---- policy (§5, §7 step 1) -----------------------------------------------------------------------------------

def policy_hash(policy) -> str:
    return hashlib.sha256(canon({k: v for k, v in policy.items() if k != "id"})).hexdigest()


def check_policy(p) -> str:
    """Step 1, in order: shape → bad-policy; id → policy-altered; fingerprints → policy-altered;
    sorting and threshold → bad-policy. Returns the 64-hex policy hash."""
    if not isinstance(p, dict) or set(p) != POLICY_FIELDS or p["format"] != POLICY_FORMAT:
        raise Refusal("bad-policy", "a policy has exactly format, name, need, signers and id")
    if not isinstance(p["name"], str) or len(p["name"]) > 120:
        raise Refusal("bad-policy", "name must be text of up to 120 code points")
    if not is_uint(p["need"]):
        raise Refusal("bad-policy", "need must be a whole number")
    if not isinstance(p["id"], str) or HEX32.fullmatch(p["id"]) is None:
        raise Refusal("bad-policy", "id must be 32 lower-case hex characters")
    if not isinstance(p["signers"], list):
        raise Refusal("bad-policy", "signers must be a list")
    for s in p["signers"]:
        if not isinstance(s, dict) or not SIGNER_FIELDS <= set(s) <= SIGNER_FIELDS | {"holder"}:
            raise Refusal("bad-policy", "a signer has exactly key, suite, public and optionally holder")
        if not isinstance(s["key"], str) or HEX32.fullmatch(s["key"]) is None:
            raise Refusal("bad-policy", "a signer key must be 32 lower-case hex characters")
        if s["suite"] not in SUITES:
            raise Refusal("bad-policy", "unknown suite %r" % (s["suite"],))
        if not _is_hex(s["public"], SUITES[s["suite"]][0]):
            raise Refusal("bad-policy", "a signer's public key is not lower-case hex of the suite's length")
        if "holder" in s and (not isinstance(s["holder"], str) or len(s["holder"]) > 120):
            raise Refusal("bad-policy", "holder must be text of up to 120 code points")
    h = policy_hash(p)
    if p["id"] != h[:32]:
        raise Refusal("policy-altered", "the policy id does not match its contents")
    for s in p["signers"]:
        if fingerprint(bytes.fromhex(s["public"]), s["suite"]) != s["key"]:
            raise Refusal("policy-altered", "key %s does not match its public key" % s["key"])
    keys = [s["key"] for s in p["signers"]]
    if any(a >= b for a, b in zip(keys, keys[1:])):
        raise Refusal("bad-policy", "signers must be strictly sorted by key")
    if not 1 <= p["need"] <= len(keys) <= 64:
        raise Refusal("bad-policy", "the threshold is impossible")
    return h


# ---- statement context (§7 steps 9 to 13) ---------------------------------------------------------------------

def check_anchor(a, chain):
    """Step 13."""
    if chain is None:
        raise Refusal("anchor-unchecked", "the statement is anchored but no chain view was given")
    tip = chain.tip_height()
    if a["height"] > tip:
        raise Refusal("anchor-in-future", "height %d is above the tip %d" % (a["height"], tip))
    if tip - a["height"] > a["window"]:
        raise Refusal("anchor-too-old", "%d blocks behind the tip, window %d" % (tip - a["height"], a["window"]))
    known = chain.hash_at(a["height"])
    if known is None:
        raise Refusal("anchor-unknown-height", "the chain view has no block at height %d" % a["height"])
    if known != a["hash"]:
        raise Refusal("anchor-mismatch", "the chain has %s at height %d" % (known, a["height"]))


def check_time(st, now):
    """Steps 11 and 12 (not_after 0, allowed only for lone signatures, means never)."""
    if st["time"] > now + SKEW:
        raise Refusal("not-yet-valid")
    if st["not_after"] != 0 and now > st["not_after"]:
        raise Refusal("expired")


# ---- lone signatures (§7.F) ------------------------------------------------------------------------------------

def check_signature_file(sig):
    """§7.F step 2: fields, suite, hex and lengths, fingerprint."""
    if not isinstance(sig, dict) or set(sig) != SIG_FIELDS or sig["format"] != SIG_FORMAT:
        raise Refusal("not-a-signature")
    if sig["suite"] not in SUITES:
        raise Refusal("unsupported-suite", str(sig["suite"]))
    pk_len, sig_len = SUITES[sig["suite"]]
    if not _is_hex(sig["public"], pk_len) or not _is_hex(sig["sig"], sig_len):
        raise Refusal("damaged", "public and sig must be lower-case hex of the suite's lengths")
    if fingerprint(bytes.fromhex(sig["public"]), sig["suite"]) != sig["signer"]:
        raise Refusal("signer-mismatch")


def verify_lone(sig, *, trusted=None, expect_sha256=None, network="none", now=None, chain=None):
    now = int(_time.time()) if now is None else now
    try:
        check_signature_file(sig)
        if isinstance(trusted, str):
            trusted = [trusted]  # one trusted key
        if trusted is not None and sig["signer"] not in set(trusted):
            raise Refusal("untrusted-key", sig["signer"])
        st = sig["statement"]
        if _version(st) == 1:
            check_v1(st)
        else:
            check_v2(st)
        check_mldsa(sig["public"], sig["sig"], st, sig["suite"], sig["signer"])
        if expect_sha256 is not None and st["sha256"] != expect_sha256:
            raise Refusal("wrong-content")
        if st["v"] == 2:
            if st["network"] != network:
                raise Refusal("wrong-network", "statement is for %s, verifier is on %s" % (st["network"], network))
            check_time(st, now)
            if st["anchor"] is not None:
                check_anchor(st["anchor"], chain)
    except Refusal as r:
        return Result(False, r.code, r.detail)
    return Result(True, signed_by=[sig["signer"]], statement=st)


def verify_lone_text(text, **kw):
    try:
        sig = parse(text)
    except ParseRefusal as e:
        return Result(False, e.code, e.detail)
    return verify_lone(sig, **kw)


# ---- bundles (§7 A to E) ---------------------------------------------------------------------------------------

def _bundle_shape(bundle, fmt, policy_pattern):
    if not isinstance(bundle, dict) or set(bundle) != BUNDLE_FIELDS or bundle["format"] != fmt \
            or not isinstance(bundle["policy"], str) or policy_pattern.fullmatch(bundle["policy"]) is None \
            or not isinstance(bundle["signatures"], list) or len(bundle["signatures"]) > MAX_ENTRIES:
        raise Refusal("bad-bundle", "a bundle has exactly format, policy, statement and signatures (at most %d)"
                      % MAX_ENTRIES)


def _signatures(bundle, policy, st):
    """Steps 14 to 17: membership, then each candidate in bundle order through every check."""
    signers = {s["key"]: s for s in policy["signers"]}
    want = canon(st)
    ok = []
    for e in bundle["signatures"]:
        if not isinstance(e, dict) or not isinstance(e.get("signer"), str) or e["signer"] not in signers:
            continue  # step 14: not a candidate; skipped, never counted, never a refusal
        if set(e) != SIG_FIELDS or e["format"] != SIG_FORMAT:
            raise Refusal("not-a-signature", e["signer"])
        if e["suite"] not in SUITES:
            raise Refusal("unsupported-suite", e["signer"])
        pk_len, sig_len = SUITES[e["suite"]]
        if not _is_hex(e["public"], pk_len) or not _is_hex(e["sig"], sig_len):
            raise Refusal("damaged", e["signer"])
        if e["public"] != signers[e["signer"]]["public"]:
            raise Refusal("key-substitution", e["signer"])
        if canon(e["statement"]) != want:
            raise Refusal("mixed-statements", e["signer"])
        check_mldsa(e["public"], e["sig"], st, e["suite"], e["signer"])
        if e["signer"] not in ok:
            ok.append(e["signer"])
    if len(ok) < policy["need"]:
        raise Refusal("below-threshold", "%d of %d" % (len(ok), policy["need"]))
    return ok


def verify_bundle(bundle, policy, *, expect_sha256, network="none", now=None, chain=None, ledger=None,
                  allow_v1=False, max_lifetime=MAX_LIFETIME):
    now = int(_time.time()) if now is None else now
    try:
        # A. Policy and request
        ph = check_policy(policy)
        if expect_sha256 is None:
            raise Refusal("needs-content", "say what is being approved")
        if isinstance(bundle, dict) and bundle.get("format") == BUNDLE_V1:
            if not allow_v1:
                raise Refusal("legacy-v1", "a v1 bundle binds no policy hash, network, expiry or nonce")
            return _verify_v1(bundle, policy, expect_sha256)
        _bundle_shape(bundle, BUNDLE_V2, HEX64)
        if bundle["policy"] != ph:
            raise Refusal("wrong-policy", "the bundle is for policy %s" % bundle["policy"])
        # B. Statement, checked once
        st = bundle["statement"]
        check_v2(st)
        if st["policy"] != ph:
            raise Refusal("wrong-policy", "the statement is for policy %s" % st["policy"])
        if st["not_after"] == 0:
            raise Refusal("no-expiry")
        if st["not_after"] - st["time"] > max_lifetime:
            raise Refusal("lifetime-too-long", "%d s, at most %d" % (st["not_after"] - st["time"], max_lifetime))
        if st["sha256"] != expect_sha256:
            raise Refusal("wrong-content")
        if st["network"] != network:
            raise Refusal("wrong-network", "statement is for %s, verifier is on %s" % (st["network"], network))
        if st["network"] != "none" and st["anchor"] is None:
            raise Refusal("anchor-required")
        check_time(st, now)
        if st["anchor"] is not None:
            check_anchor(st["anchor"], chain)
        # C and D. Signatures, threshold, then the ledger last
        ok = _signatures(bundle, policy, st)
        if ledger is not None and not ledger.claim("%s:%s" % (ph, st["nonce"])):
            raise Refusal("replay")
    except Refusal as r:
        return Result(False, r.code, r.detail)
    return Result(True, signed_by=ok, statement=st)


def _verify_v1(bundle, policy, expect_sha256):
    """§7.E: a v1 bundle when the verifier explicitly allows v1. Raises Refusal or returns a Result."""
    _bundle_shape(bundle, BUNDLE_V1, HEX32)
    if bundle["policy"] != policy["id"]:
        raise Refusal("wrong-policy", "the bundle is for policy %s" % bundle["policy"])
    st = bundle["statement"]
    if _version(st) != 1:
        raise Refusal("bad-statement", "a v1 bundle carries a v1 statement")
    check_v1(st)
    if st["sha256"] != expect_sha256:
        raise Refusal("wrong-content")
    ok = _signatures(bundle, policy, st)
    return Result(True, signed_by=ok, statement=st)


def verify_bundle_text(policy_text, bundle_text, **kw):
    """Step 0: the policy file, then the bundle file, parsed strictly; then steps 1 to 18."""
    try:
        policy = parse(policy_text)
        bundle = parse(bundle_text)
    except ParseRefusal as e:
        return Result(False, e.code, e.detail)
    return verify_bundle(bundle, policy, **kw)
