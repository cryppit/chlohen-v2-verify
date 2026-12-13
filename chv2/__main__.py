"""Command line: python -m chv2 vectors FILE [--fixtures DIR]"""
import argparse
import json
import sys
from pathlib import Path

from .vectors import run_vectors


def main(argv=None):
    ap = argparse.ArgumentParser(prog="chv2", description="Independent ChloHen-PQ Sign v2 verifier")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("vectors", help="run a test-vector file against this verifier")
    v.add_argument("file")
    v.add_argument("--fixtures", default=str(Path(__file__).resolve().parent.parent / "fixtures"))
    a = ap.parse_args(argv)
    report = run_vectors(json.loads(Path(a.file).read_text()), a.fixtures)
    for f in report["failed"]:
        print("FAIL %s\n  expected %s\n  got      %s" % (f["name"], f["want"], f["got"]))
    print("%d of %d cases match" % (report["passed"], report["total"]))
    return 0 if not report["failed"] else 1


if __name__ == "__main__":
    sys.exit(main())
