"""The revision-2 vector format (§12): inputs as exact file text, a chain fixture by name, and a conformance report
in the kit's format (chlohen-pq-sign-v2-conformance-1)."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from chv2.chain import FixtureChain
from chv2.strictjson import canon
from chv2.vectors import conformance_report, run_vectors
from tests.helpers import FIX, MAINNET, NOW, TESTNET, Key, make_bundle, make_policy, policy_hash, statement_v2

A, B, C = Key("alice"), Key("bob"), Key("carol")
P = make_policy([A, B, C], 2)
TN = FixtureChain(FIX / "zcash-testnet.json")
ANCHOR = {"height": 280000, "hash": TN.hash_at(280000), "window": 10}
S = statement_v2(policy=policy_hash(P), anchor=ANCHOR)
BUNDLE = make_bundle(P, [B.sign(S), A.sign(S)])
SIGNED = [B.fp, A.fp]  # acceptance order = bundle order


def case(name, expected, **inputs):
    base = {"kind": "bundle", "bundle_text": canon(BUNDLE).decode(), "policy_text": canon(P).decode(),
            "expect_sha256": S["sha256"], "network": TESTNET, "now": NOW,
            "chain": {"fixture": "zcash-testnet.json", "tip": 280001}}
    return {"name": name, "inputs": base | inputs, "expected": expected}


CASES = [
    case("positive", [{"ok": True, "signed_by": SIGNED}]),
    case("replay", [{"ok": True, "signed_by": SIGNED}, {"ok": False, "code": "replay"}], repeat=2),
    case("wrong network", [{"ok": False, "code": "wrong-network"}], network=MAINNET),
    case("no chain view", [{"ok": False, "code": "anchor-unchecked"}], chain=None),
    case("lifetime setting", [{"ok": False, "code": "lifetime-too-long"}], max_lifetime=60),
    case("bad json", [{"ok": False, "code": "bad-json"}], bundle_text="{"),
    case("no content", [{"ok": False, "code": "needs-content"}], expect_sha256=None),
    {"name": "lone", "inputs": {"kind": "signature", "signature_text": canon(A.sign(S)).decode(), "network": TESTNET,
                                "now": NOW, "chain": {"fixture": "zcash-testnet.json", "tip": 280001}},
     "expected": [{"ok": True}]},
    {"name": "lone trusted as one string", "inputs": {"kind": "signature", "signature_text": canon(A.sign(S)).decode(),
                                                      "trusted": A.fp, "network": TESTNET, "now": NOW,
                                                      "chain": {"fixture": "zcash-testnet.json", "tip": 280001}},
     "expected": [{"ok": True}]},
    {"name": "lone untrusted", "inputs": {"kind": "signature", "signature_text": canon(A.sign(S)).decode(),
                                          "trusted": [B.fp], "network": TESTNET, "now": NOW, "chain": None},
     "expected": [{"ok": False, "code": "untrusted-key"}]},
]


def test_all_cases_match():
    report = run_vectors({"cases": CASES}, FIX)
    assert report["failed"] == [], report["failed"]
    assert report["passed"] == len(CASES)


def test_signed_by_order_matters():
    bad = [case("positive", [{"ok": True, "signed_by": [A.fp, B.fp]}])]
    report = run_vectors({"cases": bad}, FIX)
    assert report["passed"] == 0
    assert report["failed"][0]["got"] == [{"ok": True, "signed_by": SIGNED}]


def test_conformance_report_format(tmp_path):
    f = tmp_path / "v.json"
    f.write_bytes(json.dumps({"cases": CASES}).encode())
    lines = conformance_report(f, FIX).splitlines()
    head = json.loads(lines[0])
    assert head["format"] == "chlohen-pq-sign-v2-conformance-1"
    assert head["vectors_sha256"] == hashlib.sha256(f.read_bytes()).hexdigest()
    assert head["cases"] == len(CASES)
    assert head["implementation"].startswith("chv2")
    rows = [json.loads(x) for x in lines[1:]]
    assert [r["case"] for r in rows] == [c["name"] for c in CASES]
    assert rows[1]["results"] == [{"ok": True, "signed_by": SIGNED}, {"ok": False, "code": "replay"}]


def test_cli(tmp_path):
    f = tmp_path / "v.json"
    f.write_text(json.dumps({"cases": CASES}))
    root = Path(__file__).parent.parent
    ok = subprocess.run([sys.executable, "-m", "chv2", "vectors", str(f), "--fixtures", str(FIX)], cwd=root,
                        capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "%d of %d" % (len(CASES), len(CASES)) in ok.stdout
    out = tmp_path / "r.jsonl"
    c = subprocess.run([sys.executable, "-m", "chv2", "conformance", str(f), "--fixtures", str(FIX), "--out", str(out)],
                       cwd=root, capture_output=True, text=True)
    assert c.returncode == 0, c.stdout + c.stderr
    assert len(out.read_text().splitlines()) == len(CASES) + 1
    f.write_text(json.dumps({"cases": [case("positive", [{"ok": False, "code": "expired"}])]}))
    bad = subprocess.run([sys.executable, "-m", "chv2", "vectors", str(f), "--fixtures", str(FIX)], cwd=root,
                         capture_output=True, text=True)
    assert bad.returncode == 1
