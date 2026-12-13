"""Run test vectors in the revision-2 format (§12) and write conformance reports.

Each case: {name, inputs: {kind: "bundle" | "signature", policy_text, bundle_text | signature_text, network, now,
expect_sha256?, chain: {fixture, tip} | null, trusted?, allow_v1?, max_lifetime?, repeat?}, expected: [...]}.
A case with repeat n verifies n times against one fresh ledger. signed_by is compared in acceptance order.
"""
import hashlib
import json
from pathlib import Path

from .chain import FixtureChain
from .ledger import MemoryLedger
from .verify import verify_bundle_text, verify_lone_text

REPORT_FORMAT = "chlohen-pq-sign-v2-conformance-1"
IMPLEMENTATION = "chv2 (cryppit/chlohen-v2-verify, independent of the reference code)"
VERSION = "spec revision 2"


def _outcome(r, lone=False):
    """A result as the kit writes it. signed_by lists policy signers, so a lone signature has none."""
    if not r.ok:
        return {"ok": False, "code": r.code}
    return {"ok": True} if lone else {"ok": True, "signed_by": list(r.signed_by)}


def run_case(inputs, fixtures, _chains={}):
    c = inputs.get("chain")
    chain = None
    if c:
        path = str(Path(fixtures) / c["fixture"])
        if path not in _chains:
            _chains[path] = FixtureChain(path)
        chain = _chains[path].view(c["tip"])
    ledger = MemoryLedger()
    rep = inputs.get("repeat") or 1
    runs = 2 if rep is True else int(rep)
    common = {"expect_sha256": inputs.get("expect_sha256"), "network": inputs.get("network", "none"),
              "now": inputs["now"], "chain": chain}
    out = []
    for _ in range(runs):
        if inputs["kind"] == "bundle":
            kw = {"ledger": ledger, "allow_v1": bool(inputs.get("allow_v1", False))}
            if inputs.get("max_lifetime") is not None:
                kw["max_lifetime"] = inputs["max_lifetime"]
            r = verify_bundle_text(inputs["policy_text"], inputs["bundle_text"], **common, **kw)
        else:
            r = verify_lone_text(inputs["signature_text"], trusted=inputs.get("trusted"), **common)
        out.append(_outcome(r, lone=inputs["kind"] != "bundle"))
    return out


def _cases(doc):
    return doc if isinstance(doc, list) else doc.get("cases") or doc.get("vectors") or []


def run_vectors(doc, fixtures):
    passed, failed = 0, []
    cases = _cases(doc)
    for i, case in enumerate(cases):
        got = run_case(case["inputs"], fixtures)
        if got == case["expected"]:
            passed += 1
        else:
            failed.append({"name": case.get("name", "case %d" % i), "want": case["expected"], "got": got})
    return {"passed": passed, "total": len(cases), "failed": failed}


def conformance_report(path, fixtures) -> str:
    """The kit's report: a header line, then one line per case (JSON Lines)."""
    raw = Path(path).read_bytes()
    cases = _cases(json.loads(raw))
    lines = [json.dumps({"format": REPORT_FORMAT, "implementation": IMPLEMENTATION, "version": VERSION,
                         "vectors_sha256": hashlib.sha256(raw).hexdigest(), "cases": len(cases)})]
    for case in cases:
        lines.append(json.dumps({"case": case["name"], "results": run_case(case["inputs"], fixtures)}))
    return "\n".join(lines) + "\n"
