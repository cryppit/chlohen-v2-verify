"""Command line:
  python -m chv2 vectors FILE [--fixtures DIR]                     run a vector file, list differences
  python -m chv2 conformance FILE [--fixtures DIR] [--out REPORT]  write a conformance report (JSON Lines)
"""
import argparse
import json
import sys
from pathlib import Path

from .vectors import conformance_report, run_vectors

DEFAULT_FIXTURES = str(Path(__file__).resolve().parent.parent / "fixtures")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="chv2", description="Independent ChloHen-PQ Sign v2 verifier")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("vectors", help="run a test-vector file against this verifier")
    c = sub.add_parser("conformance", help="write a chlohen-pq-sign-v2-conformance-1 report")
    for p in (v, c):
        p.add_argument("file")
        p.add_argument("--fixtures", default=DEFAULT_FIXTURES, help="folder holding the chain fixture files")
    c.add_argument("--out")
    a = ap.parse_args(argv)
    if a.cmd == "conformance":
        text = conformance_report(a.file, a.fixtures)
        if a.out:
            Path(a.out).write_text(text)
            print("wrote %s: %d cases" % (a.out, len(text.splitlines()) - 1))
        else:
            sys.stdout.write(text)
        return 0
    report = run_vectors(json.loads(Path(a.file).read_text()), a.fixtures)
    for f in report["failed"]:
        print("FAIL %s\n  expected %s\n  got      %s" % (f["name"], f["want"], f["got"]))
    print("%d of %d cases match" % (report["passed"], report["total"]))
    return 0 if not report["failed"] else 1


if __name__ == "__main__":
    sys.exit(main())
