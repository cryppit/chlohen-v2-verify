import json
from pathlib import Path

import pytest

from chv2.statement import CONTEXT, Refusal, check_v1, check_v2, fingerprint, message

V1 = json.loads((Path(__file__).parent.parent / "fixtures" / "chlohen-pq-sign-v1.json").read_text())


def good():
    return {
        "v": 2,
        "sha256": "ab" * 32,
        "label": "treasury-transfer-0002",
        "purpose": "approve",
        "time": 1765600000,
        "nonce": "0f" * 16,
        "policy": "12" * 32,
        "network": "zcash:05a60a92d99d85997cce3b87616c089f",
        "not_after": 1765686400,
        "anchor": {"height": 280000, "hash": "00" * 32, "window": 10},
    }


def code(fn, *a, **kw):
    with pytest.raises(Refusal) as e:
        fn(*a, **kw)
    return e.value.code


def test_good_statement_passes():
    check_v2(good())


def test_lone_statement_may_have_empty_policy_none_network_and_no_anchor():
    st = good() | {"policy": "", "network": "none", "anchor": None, "not_after": 0}
    check_v2(st)


@pytest.mark.parametrize("field", list(good()))
def test_missing_field_is_bad_statement(field):
    st = good()
    del st[field]
    assert code(check_v2, st) == "bad-statement"


def test_extra_field_is_bad_statement():
    assert code(check_v2, good() | {"memo": "x"}) == "bad-statement"


@pytest.mark.parametrize("field,value", [
    ("v", 3),
    ("sha256", "AB" * 32),
    ("sha256", "ab" * 31),
    ("nonce", "0F" * 16),
    ("nonce", "0f" * 15),
    ("policy", "12" * 16),          # revision 2: the full 64-hex policy hash, not the 32-hex id
    ("policy", "12" * 31),
    ("policy", "AB" * 32),
    ("network", "zcash:05A60A92D99D85997CCE3B87616C089F"),
    ("network", "testnet"),
    ("network", "Zcash:05a60a92d99d85997cce3b87616c089f"),
    ("network", "abcdefghijklmnopq:05a60a92d99d85997cce3b87616c089f"),   # prefix of 17 characters
    ("network", "1cash:05a60a92d99d85997cce3b87616c089f"),
    ("time", 2**53),
    ("not_after", 2**53),
    ("anchor", {"height": 2**53, "hash": "00" * 32, "window": 10}),
    ("label", "x" * 301),
    ("purpose", ""),
    ("purpose", "p" * 41),
    ("time", True),
    ("time", "1765600000"),
    ("not_after", False),
    ("anchor", {"height": 280000, "hash": "00" * 32}),
    ("anchor", {"height": 280000, "hash": "00" * 32, "window": 0}),
    ("anchor", {"height": 280000, "hash": "00" * 32, "window": 100001}),
    ("anchor", {"height": 280000, "hash": "AA" * 32, "window": 10}),
    ("anchor", {"height": True, "hash": "00" * 32, "window": 10}),
    ("anchor", {"height": 280000, "hash": "00" * 32, "window": 10, "x": 1}),
])
def test_invalid_field_is_bad_statement(field, value):
    assert code(check_v2, good() | {field: value}) == "bad-statement"


def test_label_limit_counts_code_points_not_utf16_units():
    check_v2(good() | {"label": "🚀" * 300})


def test_v1_statement_is_bad_statement_for_v2_check():
    assert code(check_v2, dict(V1["statement"])) == "bad-statement"


def test_not_after_before_time_is_bad_statement():
    assert code(check_v2, good() | {"not_after": good()["time"] - 1}) == "bad-statement"
    check_v2(good() | {"not_after": good()["time"]})


def test_network_prefix_of_16_characters_is_allowed():
    check_v2(good() | {"network": "abcdefghijklmnop:05a60a92d99d85997cce3b87616c089f"})
    check_v2(good() | {"network": "a-1:05a60a92d99d85997cce3b87616c089f"})


def test_largest_integer_is_allowed():
    check_v2(good() | {"time": 2**53 - 1, "not_after": 2**53 - 1})


def test_contexts_per_version():
    assert CONTEXT == {1: b"", 2: b"chlohen-pq-sign/v2"}


def test_v1_statement_from_their_vector_passes_v1_check():
    check_v1(V1["statement"])


def test_v1_check_refuses_extra_fields():
    assert code(check_v1, V1["statement"] | {"nonce": "00" * 16}) == "bad-statement"


def test_fingerprint_matches_their_policy_keys():
    for s in V1["policy"]["signers"]:
        assert fingerprint(bytes.fromhex(s["public"]), s["suite"]) == s["key"]


def test_message_uses_version_domain():
    st = good()
    m = message(st, "ml-dsa-65", "aa" * 16)
    assert m.startswith(b"CHLOHEN-PQ-SIG-v2\n{")
    assert message(V1["statement"], "ml-dsa-65", "aa" * 16).startswith(b"CHLOHEN-PQ-SIG-v1\n{")
