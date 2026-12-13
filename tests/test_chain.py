import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from chv2.chain import ChainError, FixtureChain, RpcChain
from chv2.verify import verify_lone
from tests.helpers import FIX, NOW, TESTNET, Key, statement_v2

TN = FixtureChain(FIX / "zcash-testnet.json")
MN = FixtureChain(FIX / "zcash-mainnet.json")
ALICE = Key("alice")


def anchored(height, hash_, window):
    return ALICE.sign(statement_v2(anchor={"height": height, "hash": hash_, "window": window}))


def run(sig, chain):
    return verify_lone(sig, network=TESTNET, now=NOW, chain=chain)


def test_fixture_knows_its_network_and_recomputes_hashes():
    assert TN.network_id == TESTNET
    assert TN.hash_at(280000) == json.loads((FIX / "zcash-testnet.json").read_text())["blocks"]["280000"]["hash"]
    assert TN.hash_at(500) is None


def test_fixture_with_a_changed_header_is_refused(tmp_path):
    d = json.loads((FIX / "zcash-testnet.json").read_text())
    h = d["blocks"]["1"]["header"]
    d["blocks"]["1"]["header"] = h[:200] + ("0" if h[200] != "0" else "1") + h[201:]
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(d))
    with pytest.raises(ChainError):
        FixtureChain(p)


def test_tip_limits_the_view():
    view = TN.view(tip=5)
    assert view.tip_height() == 5
    assert view.hash_at(5) == TN.hash_at(5)
    assert view.hash_at(6) is None


def test_positive_anchor_280000_window_10_tip_280001():
    assert run(anchored(280000, TN.hash_at(280000), 10), TN.view(tip=280001)).ok


def test_hash_from_279999_at_height_280000_is_mismatch():
    assert run(anchored(280000, TN.hash_at(279999), 10), TN.view(tip=280001)).code == "anchor-mismatch"


def test_mainnet_block_5_at_testnet_height_5_is_mismatch():
    assert run(anchored(5, MN.hash_at(5), 10), TN.view(tip=10)).code == "anchor-mismatch"


def test_anchor_2_tip_10_window_5_is_too_old():
    assert run(anchored(2, TN.hash_at(2), 5), TN.view(tip=10)).code == "anchor-too-old"
    assert run(anchored(5, TN.hash_at(5), 5), TN.view(tip=10)).ok


def test_anchor_10_view_ending_at_5_is_in_future():
    assert run(anchored(10, TN.hash_at(10), 5), TN.view(tip=5)).code == "anchor-in-future"


def test_anchored_without_chain_view_is_unchecked():
    assert run(anchored(280000, TN.hash_at(280000), 10), None).code == "anchor-unchecked"


def test_height_the_view_does_not_know_is_anchor_unknown_height():
    # Revision 2 (review point 7): a distinct code from "no chain view given".
    assert run(anchored(500, "00" * 32, 100000), TN.view(tip=100400)).code == "anchor-unknown-height"


class _Node(BaseHTTPRequestHandler):
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append(self.headers.get("Authorization"))
        if req["method"] == "getblockcount":
            out = {"result": 280001, "error": None}
        elif req["method"] == "getblockhash" and req["params"][0] <= 280001:
            out = {"result": TN.hash_at(req["params"][0]) or "11" * 32, "error": None}
        else:
            out = {"result": None, "error": {"code": -8, "message": "Block height out of range"}}
        body = json.dumps(out | {"id": req["id"]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def node():
    srv = HTTPServer(("127.0.0.1", 0), _Node)
    srv.seen = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def test_rpc_chain_reads_tip_and_hashes_from_a_node(node):
    c = RpcChain("http://127.0.0.1:%d" % node.server_port, auth="user:pw")
    assert c.tip_height() == 280001
    assert c.hash_at(280000) == TN.hash_at(280000)
    assert c.hash_at(999999) is None
    assert node.seen[0].startswith("Basic ")
    assert run(anchored(280000, TN.hash_at(280000), 10), c).ok
