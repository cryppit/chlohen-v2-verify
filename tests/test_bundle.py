import copy
import hashlib

import pytest

from chv2.chain import FixtureChain
from chv2.ledger import MemoryLedger, SqliteLedger
from chv2.verify import check_policy, verify_bundle
from chv2.statement import Refusal
from tests.helpers import FIX, MAINNET, NOW, TESTNET, V1, Key, make_bundle, make_policy, statement_v2

A, B, C, OUT = Key("alice"), Key("bob"), Key("carol"), Key("outsider")
P = make_policy([A, B, C], 2)
P2 = make_policy([A, B, C], 2, name="Other policy, same keys")
TN = FixtureChain(FIX / "zcash-testnet.json")
VIEW = TN.view(tip=280001)
ANCHOR = {"height": 280000, "hash": TN.hash_at(280000), "window": 10}
SHA = statement_v2()["sha256"]


def st(**over):
    return statement_v2(**({"policy": P["id"], "anchor": ANCHOR} | over))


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
    b["policy"] = P2["id"]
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


def test_outsider_over_a_different_statement_blocks_under_the_draft_but_not_with_extras():
    s = st()
    b = make_bundle(P, [A.sign(s), B.sign(s), OUT.sign(s | {"label": "noise"})])
    assert run(b).code == "mixed-statements"
    assert run(b, extras=True).ok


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
    # Python's == says {"time": 1} == {"time": True}; the canonical bytes differ.
    s = st()
    b = make_bundle(P, [A.sign(s), B.sign(s)])
    b["signatures"][1] = copy.deepcopy(b["signatures"][1])
    b["signatures"][1]["statement"]["not_after"] = float(s["not_after"])
    assert run(b).code == "mixed-statements"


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
