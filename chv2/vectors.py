"""Run test vectors in the draft's format (§7) against this verifier.

Each case: {name?, inputs: {kind: "bundle" | "signature", bundle | signature, policy, expect_sha256, network,
now, chain: {fixture, tip} | null, trusted?, repeat?}, expected: [{ok, code | signed_by}, ...]}.
A repeat case runs twice against one ledger. signed_by is compared as a set.
"""
from pathlib import Path

from .chain import FixtureChain
from .ledger import MemoryLedger
from .verify import verify_bundle, verify_lone


def _outcome(r):
    return {"ok": True, "signed_by": sorted(r.signed_by)} if r.ok else {"ok": False, "code": r.code}


def _norm(e):
    return {"ok": True, "signed_by": sorted(e.get("signed_by", []))} if e.get("ok") else {"ok": False, "code": e.get("code")}


def run_case(inputs, fixtures):
    c = inputs.get("chain")
    chain = FixtureChain(Path(fixtures) / c["fixture"]).view(c["tip"]) if c else None
    ledger = MemoryLedger()
    runs = 2 if inputs.get("repeat") else 1
    out = []
    for _ in range(runs):
        if inputs["kind"] == "bundle":
            r = verify_bundle(inputs["bundle"], inputs["policy"], expect_sha256=inputs.get("expect_sha256"),
                              network=inputs.get("network", "none"), now=inputs["now"], chain=chain, ledger=ledger)
        else:
            r = verify_lone(inputs["signature"], trusted=inputs.get("trusted"),
                            expect_sha256=inputs.get("expect_sha256"), network=inputs.get("network", "none"),
                            now=inputs["now"], chain=chain)
        out.append(_outcome(r))
    return out


def run_vectors(doc, fixtures):
    cases = doc if isinstance(doc, list) else doc.get("cases") or doc.get("vectors") or []
    passed, failed = 0, []
    for i, case in enumerate(cases):
        got = run_case(case["inputs"], fixtures)
        want = [_norm(e) for e in case["expected"]]
        if got == want:
            passed += 1
        else:
            failed.append({"name": case.get("name", "case %d" % i), "want": want, "got": got})
    return {"passed": passed, "total": len(cases), "failed": failed}
