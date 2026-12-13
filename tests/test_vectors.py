import json
import subprocess
import sys
from pathlib import Path

from chv2.chain import FixtureChain
from chv2.vectors import run_vectors
from tests.helpers import FIX, MAINNET, NOW, TESTNET, Key, make_bundle, make_policy, statement_v2

A, B, C = Key("alice"), Key("bob"), Key("carol")
P = make_policy([A, B, C], 2)
TN = FixtureChain(FIX / "zcash-testnet.json")
ANCHOR = {"height": 280000, "hash": TN.hash_at(280000), "window": 10}
S = statement_v2(policy=P["id"], anchor=ANCHOR)
BUNDLE = make_bundle(P, [A.sign(S), B.sign(S)])


def case(name, expected, **inputs):
    base = {"kind": "bundle", "bundle": BUNDLE, "policy": P, "expect_sha256": S["sha256"], "network": TESTNET,
            "now": NOW, "chain": {"fixture": "zcash-testnet.json", "tip": 280001}}
    return {"name": name, "inputs": base | inputs, "expected": expected}


CASES = [
    case("positive", [{"ok": True, "signed_by": sorted([A.fp, B.fp])}]),
    case("replay", [{"ok": True, "signed_by": [A.fp, B.fp]}, {"ok": False, "code": "replay"}], repeat=True),
    case("wrong network", [{"ok": False, "code": "wrong-network"}], network=MAINNET),
    case("no chain view", [{"ok": False, "code": "anchor-unchecked"}], chain=None),
    {"name": "lone", "inputs": {"kind": "signature", "signature": A.sign(S), "network": TESTNET, "now": NOW,
                                "chain": {"fixture": "zcash-testnet.json", "tip": 280001}},
     "expected": [{"ok": True, "signed_by": [A.fp]}]},
    {"name": "lone untrusted", "inputs": {"kind": "signature", "signature": A.sign(S), "trusted": [B.fp],
                                          "network": TESTNET, "now": NOW},
     "expected": [{"ok": False, "code": "untrusted-key"}]},
]


def test_all_cases_match():
    report = run_vectors({"cases": CASES}, FIX)
    assert report["failed"] == [], report["failed"]
    assert report["passed"] == len(CASES)


def test_a_wrong_expectation_is_reported_with_both_results():
    bad = [case("positive", [{"ok": False, "code": "expired"}])]
    report = run_vectors(bad, FIX)
    assert report["passed"] == 0
    assert report["failed"][0]["name"] == "positive"
    assert report["failed"][0]["got"] == [{"ok": True, "signed_by": sorted([A.fp, B.fp])}]


def test_cli_exit_code(tmp_path):
    f = tmp_path / "v.json"
    f.write_text(json.dumps({"cases": CASES}))
    root = Path(__file__).parent.parent
    ok = subprocess.run([sys.executable, "-m", "chv2", "vectors", str(f), "--fixtures", str(FIX)], cwd=root,
                        capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "6 of 6" in ok.stdout
    f.write_text(json.dumps([case("positive", [{"ok": False, "code": "expired"}])]))
    bad = subprocess.run([sys.executable, "-m", "chv2", "vectors", str(f), "--fixtures", str(FIX)], cwd=root,
                         capture_output=True, text=True)
    assert bad.returncode == 1
