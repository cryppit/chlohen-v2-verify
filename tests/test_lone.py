import copy
import hashlib

import pytest

from chv2.verify import verify_lone, verify_lone_text
from chv2.strictjson import canon
from tests.helpers import MAINNET, NOW, TESTNET, V1, Key, statement_v2

ALICE = Key("alice")
BOB = Key("bob")


def flip(hexstr, i=10):
    b = bytearray(bytes.fromhex(hexstr))
    b[i] ^= 1
    return b.hex()


@pytest.mark.parametrize("i", range(3))
def test_their_v1_signatures_verify(i):
    sig = V1["signatures"][i]
    r = verify_lone(sig, now=NOW)
    assert r.ok, r.code
    assert r.signed_by == [sig["signer"]]


def test_their_v1_signature_checks_content():
    sig = V1["signatures"][0]
    good = hashlib.sha256(bytes.fromhex(V1["content_hex"])).hexdigest()
    assert verify_lone(sig, expect_sha256=good, now=NOW).ok
    assert verify_lone(sig, expect_sha256="00" * 32, now=NOW).code == "wrong-content"


def test_untrusted_key():
    sig = V1["signatures"][0]
    assert verify_lone(sig, trusted={"ff" * 16}, now=NOW).code == "untrusted-key"
    assert verify_lone(sig, trusted={sig["signer"]}, now=NOW).ok


def test_untrusted_key_is_reported_before_a_bad_statement():
    sig = ALICE.sign(statement_v2())
    sig["statement"]["memo"] = "x"
    assert verify_lone(sig, trusted={BOB.fp}, network=TESTNET, now=NOW).code == "untrusted-key"


@pytest.mark.parametrize("change,code", [
    (lambda s: s.update(format="chlohen-pq-signature-2"), "not-a-signature"),
    (lambda s: s.update(suite="slh-dsa-shake-128s"), "unsupported-suite"),
    (lambda s: s.update(public=s["public"][:-2]), "damaged"),
    (lambda s: s.update(sig=s["sig"] + "00"), "damaged"),
    (lambda s: s.update(sig="zz" + s["sig"][2:]), "damaged"),
    (lambda s: s.update(signer="ab" * 16), "signer-mismatch"),
    (lambda s: s.update(sig=flip(s["sig"])), "bad-signature"),
    (lambda s: s["statement"].update(label="treasury-transfer-0002"), "bad-signature"),
])
def test_malformed_and_forged_signatures(change, code):
    sig = copy.deepcopy(V1["signatures"][0])
    change(sig)
    assert verify_lone(sig, now=NOW).code == code


def test_not_a_dict_is_not_a_signature():
    assert verify_lone("hello", now=NOW).code == "not-a-signature"


def test_v2_lone_signature_verifies_on_its_network():
    r = verify_lone(ALICE.sign(statement_v2()), network=TESTNET, now=NOW)
    assert r.ok and r.signed_by == [ALICE.fp]


def test_v2_wrong_network():
    assert verify_lone(ALICE.sign(statement_v2()), network=MAINNET, now=NOW).code == "wrong-network"


def test_v2_not_yet_valid_beyond_300_seconds_of_skew():
    sig = ALICE.sign(statement_v2(time=NOW + 301))
    assert verify_lone(sig, network=TESTNET, now=NOW).code == "not-yet-valid"
    assert verify_lone(ALICE.sign(statement_v2(time=NOW + 300)), network=TESTNET, now=NOW).ok


def test_v2_expired_after_not_after():
    sig = ALICE.sign(statement_v2(not_after=NOW - 1))
    assert verify_lone(sig, network=TESTNET, now=NOW).code == "expired"
    assert verify_lone(ALICE.sign(statement_v2(not_after=NOW)), network=TESTNET, now=NOW).ok


def test_v2_lone_signature_may_never_expire():
    assert verify_lone(ALICE.sign(statement_v2(not_after=0)), network=TESTNET, now=NOW).ok


def test_v2_bad_statement_on_a_lone_signature():
    sig = ALICE.sign(statement_v2())
    sig["statement"]["memo"] = "x"
    assert verify_lone(sig, network=TESTNET, now=NOW).code == "bad-statement"


def test_v2_signature_over_another_domain_does_not_verify():
    # A signature made over the v1 domain with v2 fields must fail ML-DSA.
    st = statement_v2()
    sig = ALICE.sign(st)
    raw = ALICE.sk.sign(b"CHLOHEN-PQ-SIG-v1\n" + __import__("chv2.strictjson", fromlist=["canon"]).canon(
        {"statement": st, "suite": "ml-dsa-65", "signer": ALICE.fp}))
    sig["sig"] = raw.hex()
    assert verify_lone(sig, network=TESTNET, now=NOW).code == "bad-signature"


def test_v2_lone_signature_with_the_empty_context_is_bad_signature():
    sig = ALICE.sign(statement_v2(), context=b"")
    assert verify_lone(sig, network=TESTNET, now=NOW).code == "bad-signature"


def test_seventh_field_is_not_a_signature():
    sig = ALICE.sign(statement_v2())
    sig["memo"] = "x"
    assert verify_lone(sig, network=TESTNET, now=NOW).code == "not-a-signature"


def test_lone_signature_made_for_a_bundle_verifies_alone():
    sig = ALICE.sign(statement_v2(policy="ab" * 32))
    assert verify_lone(sig, network=TESTNET, now=NOW).ok


def test_lone_text_parsing():
    good = canon(ALICE.sign(statement_v2())).decode()
    assert verify_lone_text(good, network=TESTNET, now=NOW).ok
    assert verify_lone_text(good[:-1], network=TESTNET, now=NOW).code == "bad-json"
    assert verify_lone_text('{"a":1,"a":1}', network=TESTNET, now=NOW).code == "non-canonical"


def test_one_trusted_key_given_as_a_string():
    sig = ALICE.sign(statement_v2())
    assert verify_lone(sig, trusted=ALICE.fp, network=TESTNET, now=NOW).ok
    assert verify_lone(sig, trusted=BOB.fp, network=TESTNET, now=NOW).code == "untrusted-key"
