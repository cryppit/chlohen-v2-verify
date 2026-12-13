"""Statement fields, signed message bytes and key fingerprints (ChloHen-PQ Sign v2 draft §2, v1 §2-3)."""
import hashlib
import re

from .strictjson import canon

DOMAIN = {1: b"CHLOHEN-PQ-SIG-v1\n", 2: b"CHLOHEN-PQ-SIG-v2\n"}
V1_FIELDS = {"v", "sha256", "label", "purpose", "time"}
V2_FIELDS = V1_FIELDS | {"nonce", "policy", "network", "not_after", "anchor"}
ANCHOR_FIELDS = {"height", "hash", "window"}
MAX_INT = 2**53 - 1

HEX64 = re.compile(r"[0-9a-f]{64}")
HEX32 = re.compile(r"[0-9a-f]{32}")
NETWORK = re.compile(r"[a-z][a-z0-9-]*:[0-9a-f]{32}")


class Refusal(Exception):
    """A verification refusal with one of the fixed error codes of §6."""

    def __init__(self, code, detail=""):
        super().__init__("%s: %s" % (code, detail) if detail else code)
        self.code = code
        self.detail = detail


def is_uint(v):
    """A JSON whole number: an int (never a bool) from 0 to 2^53 - 1."""
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= MAX_INT


def _hex(v, pattern):
    return isinstance(v, str) and pattern.fullmatch(v) is not None


def _common(st):
    # Lengths count Unicode code points (Python len), not UTF-16 units (JavaScript .length).
    if not _hex(st["sha256"], HEX64):
        raise Refusal("bad-statement", "sha256 must be 64 lower-case hex characters")
    if not isinstance(st["label"], str) or len(st["label"]) > 300:
        raise Refusal("bad-statement", "label must be text of up to 300 characters")
    if not isinstance(st["purpose"], str) or not 1 <= len(st["purpose"]) <= 40:
        raise Refusal("bad-statement", "purpose must be text of 1 to 40 characters")
    if not is_uint(st["time"]):
        raise Refusal("bad-statement", "time must be whole seconds")


def check_v1(st):
    if not isinstance(st, dict) or set(st) != V1_FIELDS or st["v"] != 1 or isinstance(st["v"], bool):
        raise Refusal("bad-statement", "a v1 statement has exactly v, sha256, label, purpose and time")
    _common(st)


def check_v2(st, extras=False):
    """Check a v2 statement's fields exactly (§2). extras adds checks we proposed but the draft does not state."""
    if isinstance(st, dict) and st.get("v") == 1 and not isinstance(st.get("v"), bool):
        raise Refusal("legacy-v1", "v1 approval: binds no policy, network or expiry")
    if not isinstance(st, dict) or set(st) != V2_FIELDS:
        raise Refusal("bad-statement", "a v2 statement has exactly these fields: " + ", ".join(sorted(V2_FIELDS)))
    if st["v"] != 2 or isinstance(st["v"], bool):
        raise Refusal("bad-statement", "v must be 2")
    _common(st)
    if not _hex(st["nonce"], HEX32):
        raise Refusal("bad-statement", "nonce must be 32 lower-case hex characters")
    if st["policy"] != "" and not _hex(st["policy"], HEX32):
        raise Refusal("bad-statement", 'policy must be 32 lower-case hex characters, or ""')
    if st["network"] != "none" and not _hex(st["network"], NETWORK):
        raise Refusal("bad-statement", 'network must be "none" or <chain>:<32 lower-case hex>')
    if not is_uint(st["not_after"]):
        raise Refusal("bad-statement", "not_after must be whole seconds")
    a = st["anchor"]
    if a is not None:
        if not isinstance(a, dict) or set(a) != ANCHOR_FIELDS:
            raise Refusal("bad-statement", "anchor must be null or exactly height, hash and window")
        if not is_uint(a["height"]) or not _hex(a["hash"], HEX64):
            raise Refusal("bad-statement", "anchor height must be a whole number and hash 64 lower-case hex")
        if not is_uint(a["window"]) or not 1 <= a["window"] <= 100000:
            raise Refusal("bad-statement", "anchor window must be 1 to 100000")
    if extras and st["not_after"] != 0 and st["not_after"] < st["time"]:
        raise Refusal("bad-statement", "not_after is before time")


def message(st, suite, signer) -> bytes:
    """The exact bytes ML-DSA signs: domain || canonical_json({statement, suite, signer})."""
    return DOMAIN[st["v"]] + canon({"statement": st, "suite": suite, "signer": signer})


def fingerprint(pk: bytes, suite: str) -> str:
    return hashlib.sha256(b"chlohen-pq-signkey-1|" + suite.encode() + b"|" + bytes(pk)).hexdigest()[:32]
