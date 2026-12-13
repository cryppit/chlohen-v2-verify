import copy
import hashlib

import pytest

from chv2.chain import FixtureChain
from chv2.ledger import MemoryLedger, SqliteLedger
from chv2.verify import check_policy, verify_bundle, verify_bundle_text
from chv2.statement import Refusal
from chv2.strictjson import canon
from tests.helpers import FIX, MAINNET, NOW, TESTNET, V1, Key, make_bundle, make_policy, policy_hash, statement_v2

A, B, C, OUT = Key("alice"), Key("bob"), Key("carol"), Key("outsider")
P = make_policy([A, B, C], 2)
P2 = make_policy([A, B, C], 2, name="Other policy, same keys")
TN = FixtureChain(FIX / "zcash-testnet.json")
VIEW = TN.view(tip=280001)
ANCHOR = {"height": 280000, "hash": TN.hash_at(280000), "window": 10}
SHA = statement_v2()["sha256"]


def st(**over):
    return statement_v2(**({"policy": policy_hash(P), "anchor": ANCHOR} | over))


def run(bundle, policy=P, expect=SHA, network=TESTNET, now=NOW, chain=VIEW, **kw):
    return verify_bundle(bundle, policy, expect_sha256=expect, network=network, now=now, chain=chain, **kw)


def good(**over):
    s = st(**over)
    return make_bundle(P, [A.sign(s), B.sign(s)])


def test_their_v1_policy_is_valid():
    check_policy(V1["policy"])


@pytest.mark.parametrize("change,code", [
    (lambda p: p.update(name="Treasury: 1 of 3"), "policy-altered"),
    (lambda p: p["signers"][0].update(key="00" * 16), "policy-altered"),
    (lambda p: p.update(format="chlohen-pq-policy-9"), "bad-policy"),
    (lambda p: p.update(signers="x"), "bad-policy"),
])
def test_policy_problems(change, code):
    p = copy.deepcopy(V1["policy"])
    change(p)
    with pytest.raises(Refusal) as e:
        check_policy(p)
    assert e.value.code == code


def test_impossible_threshold_is_bad_policy():
    with pytest.raises(Refusal) as e:
        check_policy(make_policy([A, B], 3))
    assert e.value.code == "bad-policy"


def test_positive_2_of_3_on_testnet_anchored():
    r = run(good())
    assert r.ok, r.code
    assert sorted(r.signed_by) == sorted([A.fp, B.fp])


def test_their_v1_bundle_is_legacy_v1_and_passes_only_when_allowed():
    sha = hashlib.sha256(bytes.fromhex(V1["content_hex"])).hexdigest()
    assert run(V1["bundle"], V1["policy"], expect=sha, network="none", chain=None).code == "legacy-v1"
    r = run(V1["bundle"], V1["policy"], expect=sha, network="none", chain=None, allow_v1=True)
    assert r.ok, r.code
    assert len(r.signed_by) == 2


def test_needs_content():
    assert run(good(), expect=None).code == "needs-content"


def test_bundle_for_another_policy_is_wrong_policy():
    assert run(good(), policy=P2).code == "wrong-policy"


def test_signatures_for_policy_a_presented_under_policy_b_is_wrong_policy():
    b = good()
    b["policy"] = policy_hash(P2)
    assert run(b, policy=P2).code == "wrong-policy"


def test_no_expiry_in_a_bundle():
    assert run(good(not_after=0)).code == "no-expiry"


def test_wrong_content():
    assert run(good(), expect="00" * 32).code == "wrong-content"


def test_wrong_network():
    assert run(good(), network=MAINNET).code == "wrong-network"


def test_expired_and_not_yet_valid():
    assert run(good(not_after=NOW - 1)).code == "expired"
    assert run(good(time=NOW + 301)).code == "not-yet-valid"


def test_anchor_mismatch_in_a_bundle():
    assert run(good(anchor=ANCHOR | {"hash": TN.hash_at(279999)})).code == "anchor-mismatch"


def test_one_signature_over_a_different_nonce_is_mixed_statements():
    s = st()
    b = make_bundle(P, [A.sign(s), B.sign(s | {"nonce": "6b" * 16})])
    assert run(b).code == "mixed-statements"


def test_outsider_over_a_different_statement_cannot_veto():
    s = st()
    b = make_bundle(P, [A.sign(s), B.sign(s), OUT.sign(s | {"label": "noise"})])
    r = run(b)
    assert r.ok, r.code
    assert r.signed_by == [A.fp, B.fp]


def test_outsider_over_the_same_statement_is_ignored():
    s = st()
    r = run(make_bundle(P, [A.sign(s), OUT.sign(s), B.sign(s)]))
    assert r.ok and OUT.fp not in r.signed_by


def test_policy_signer_with_another_public_key_is_key_substitution():
    s = st()
    forged = OUT.sign(s)
    forged["signer"] = B.fp
    assert run(make_bundle(P, [A.sign(s), forged])).code == "key-substitution"


def test_flipped_signature_bit_is_bad_signature():
    b = good()
    raw = bytearray(bytes.fromhex(b["signatures"][1]["sig"]))
    raw[7] ^= 1
    b["signatures"][1]["sig"] = raw.hex()
    assert run(b).code == "bad-signature"


def test_one_valid_of_two_needed_is_below_threshold():
    s = st()
    assert run(make_bundle(P, [A.sign(s)])).code == "below-threshold"


def test_same_signer_twice_counts_once():
    s = st()
    sa = A.sign(s)
    assert run(make_bundle(P, [sa, sa])).code == "below-threshold"


def test_statement_numbers_compare_as_bytes_not_values():
    # Python's == says {"window": 1} == {"window": True}; the canonical bytes differ.
    s = st(anchor=dict(ANCHOR, window=1))
    sa, sb = A.sign(s), B.sign(s)
    sb["statement"] = dict(s, anchor=dict(ANCHOR, window=True))
    assert sb["statement"] == s
    assert run(make_bundle(P, [sa, sb])).code == "mixed-statements"


def test_replay_with_a_ledger_verifies_once():
    led = MemoryLedger()
    b = good()
    assert run(b, ledger=led).ok
    assert run(b, ledger=led).code == "replay"


def test_refused_bundle_never_writes_the_ledger():
    led = MemoryLedger()
    s = st()
    assert run(make_bundle(P, [A.sign(s)]), ledger=led).code == "below-threshold"
    assert run(make_bundle(P, [A.sign(s), B.sign(s)]), ledger=led).ok


def test_sqlite_ledger_is_shared_between_instances(tmp_path):
    path = tmp_path / "ledger.sqlite"
    b = good()
    assert run(b, ledger=SqliteLedger(path)).ok
    assert run(b, ledger=SqliteLedger(path)).code == "replay"


# ---- revision 2 ----------------------------------------------------------------------------------------------

def test_bundle_carries_the_full_policy_hash():
    b = good()
    assert len(b["policy"]) == 64
    b["policy"] = P["id"]  # the 32-hex id is not a 64-hex hash
    assert run(b).code == "bad-bundle"


def test_v1_bundle_format_is_legacy_v1():
    b = good()
    b["format"] = "chlohen-pq-bundle-1"
    assert run(b).code == "legacy-v1"


@pytest.mark.parametrize("change", [
    lambda b: b.update(extra=1),
    lambda b: b.pop("signatures"),
    lambda b: b.update(format="chlohen-pq-bundle-9"),
    lambda b: b.update(signatures={}),
    lambda b: b.update(policy=b["policy"].upper()),
])
def test_bad_bundle_shapes(change):
    b = good()
    change(b)
    assert run(b).code == "bad-bundle"


def test_256_entries_allowed_257_not():
    b = good()
    b["signatures"] = b["signatures"] + [1] * 254
    assert run(b).ok
    b["signatures"].append(1)
    assert run(b).code == "bad-bundle"


def test_wrong_policy_in_the_statement():
    s = st(policy=policy_hash(P2))
    assert run(make_bundle(P, [A.sign(s), B.sign(s)])).code == "wrong-policy"


def test_lifetime_limit_default_and_setting():
    assert run(good(time=NOW - 60, not_after=NOW - 60 + 2592000)).ok
    assert run(good(time=NOW - 60, not_after=NOW - 60 + 2592001)).code == "lifetime-too-long"
    assert run(good(), max_lifetime=600).code == "lifetime-too-long"


def test_lifetime_is_checked_before_content():
    assert run(good(not_after=NOW - 60 + 2592001), expect="00" * 32).code == "lifetime-too-long"


def test_anchor_required_for_a_network():
    assert run(good(anchor=None)).code == "anchor-required"
    assert run(good(anchor=None, network="none"), network="none").ok


def test_anchor_unknown_height():
    a = {"height": 500, "hash": "00" * 32, "window": 100000}
    assert run(good(anchor=a), chain=TN.view(100400)).code == "anchor-unknown-height"


def test_anchor_unchecked_only_without_a_chain_view():
    assert run(good(), chain=None).code == "anchor-unchecked"


def test_outsider_and_junk_entries_are_skipped():
    s = st()
    junk = [1, "x", None, [], {}, {"signer": 5}, {"signer": "zz"}, OUT.sign(s | {"nonce": "11" * 16})]
    r = run(make_bundle(P, junk[:4] + [A.sign(s)] + junk[4:] + [B.sign(s)], statement=s))
    assert r.ok, r.code


@pytest.mark.parametrize("change,code", [
    (lambda e: e.pop("sig"), "not-a-signature"),
    (lambda e: e.update(x=1), "not-a-signature"),
    (lambda e: e.update(format="chlohen-pq-signature-2"), "not-a-signature"),
    (lambda e: e.update(suite="slh-dsa"), "unsupported-suite"),
    (lambda e: e.update(public=e["public"].upper()), "damaged"),
    (lambda e: e.update(sig=e["sig"][:-2]), "damaged"),
])
def test_malformed_policy_signer_entries(change, code):
    b = good()
    change(b["signatures"][1])
    assert run(b).code == code


def test_entries_are_checked_one_at_a_time_in_bundle_order():
    s = st()
    bad_sig = B.sign(s)
    raw = bytearray(bytes.fromhex(bad_sig["sig"]))
    raw[3] ^= 1
    bad_sig["sig"] = raw.hex()
    subst = C.sign(s)
    subst["public"] = A.pk.hex()
    assert run(make_bundle(P, [A.sign(s), bad_sig, subst])).code == "bad-signature"
    assert run(make_bundle(P, [A.sign(s), subst, bad_sig])).code == "key-substitution"


def test_v2_signature_with_the_empty_context_is_bad_signature():
    s = st()
    assert run(make_bundle(P, [A.sign(s), B.sign(s, context=b"")])).code == "bad-signature"


def test_statement_checks_come_before_signature_checks():
    b = good(not_after=NOW - 1)
    raw = bytearray(bytes.fromhex(b["signatures"][0]["sig"]))
    raw[0] ^= 1
    b["signatures"][0]["sig"] = raw.hex()
    assert run(b).code == "expired"


def test_policy_shape_problems_are_bad_policy():
    p = copy.deepcopy(P)
    p["need"] = "2"
    assert run(good(), policy=p).code == "bad-policy"
    p = copy.deepcopy(P)
    del p["name"]
    assert run(good(), policy=p).code == "bad-policy"
    p = copy.deepcopy(P)
    p["signers"][0]["holder"] = "h" * 121
    p["id"] = policy_hash(p)[:32]
    assert run(good(), policy=p).code == "bad-policy"


def test_policy_altered_before_needs_content():
    p = copy.deepcopy(P)
    p["need"] = 1
    assert run(good(), policy=p, expect=None).code == "policy-altered"


# ---- whole files ---------------------------------------------------------------------------------------------

def run_text(policy_text, bundle_text, **kw):
    kw = {"expect_sha256": SHA, "network": TESTNET, "now": NOW, "chain": VIEW} | kw
    return verify_bundle_text(policy_text, bundle_text, **kw)


def test_text_positive():
    r = run_text(canon(P).decode(), canon(good()).decode())
    assert r.ok, r.code


def test_policy_file_is_parsed_first():
    assert run_text("{", "[").code == "bad-json"
    assert run_text('{"a":1,"a":1}', "{").code == "non-canonical"
    assert run_text(canon(P).decode(), '{"a":1,"a":1}').code == "non-canonical"


def test_a_duplicate_key_in_an_outsiders_entry_refuses_the_file():
    b = good()
    b["signatures"].append({"signer": "x"})
    text = canon(b).decode()
    assert run_text(canon(P).decode(), text).ok
    text = text.replace('{"signer":"x"}', '{"signer":"x","signer":"y"}')
    assert run_text(canon(P).decode(), text).code == "non-canonical"


# ---- choices the revision-2 text leaves open (not covered by any of the 111 vectors) ---------------------------

@pytest.mark.parametrize("change", [
    lambda s: s.update(suite="slh-dsa-shake-128s"),      # "format known" read as: the suite is ml-dsa-65
    lambda s: s.update(public=s["public"][:-2]),           # "lengths and hex valid" read as: 1952-byte key
])
def test_policy_signer_suite_and_key_length_are_policy_shape(change):
    p = copy.deepcopy(P)
    change(p["signers"][0])
    p["id"] = policy_hash(p)[:32]
    assert run(good(), policy=p).code == "bad-policy"


def test_v1_bundle_with_a_v2_statement_when_v1_is_allowed_is_bad_statement():
    b = good()
    b["format"], b["policy"] = "chlohen-pq-bundle-1", P["id"]
    assert run(b, allow_v1=True).code == "bad-statement"
