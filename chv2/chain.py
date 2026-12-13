"""Chain views for anchor checks (draft §4): tip_height() and hash_at(height) -> hash or None.

FixtureChain reads recorded real blocks and recomputes every hash from its header before trusting it.
RpcChain asks the verifier's own Zebra or zcashd node (getblockcount, getblockhash).
"""
import base64
import hashlib
import json
import urllib.error
import urllib.request
from pathlib import Path

GENESIS = {
    "zcash:00040fe8ec8471911baa1db1266ea15d": "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08",
    "zcash:05a60a92d99d85997cce3b87616c089f": "05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38",
}
HEADER_LEN = 1487


class ChainError(Exception):
    pass


def block_hash(header: bytes) -> str:
    """Display-order block hash: SHA-256d of the header, byte-reversed (as getblockhash shows it)."""
    return hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()


class _View:
    def __init__(self, hashes, tip):
        self._hashes, self._tip = hashes, tip

    def tip_height(self):
        return self._tip

    def hash_at(self, height):
        return self._hashes.get(height) if height <= self._tip else None


class FixtureChain(_View):
    def __init__(self, path):
        doc = json.loads(Path(path).read_text())
        self.network_id = doc.get("network_id")
        if GENESIS.get(self.network_id) != doc.get("genesis_hash"):
            raise ChainError("unknown network or wrong genesis hash")
        hashes = {}
        for h, b in doc["blocks"].items():
            hdr = bytes.fromhex(b["header"])
            if len(hdr) != HEADER_LEN or block_hash(hdr) != b["hash"] or hdr[4:36][::-1].hex() != b["prev"]:
                raise ChainError("height %s: header does not give the recorded hash" % h)
            hashes[int(h)] = b["hash"]
        for h, v in hashes.items():
            below = doc["blocks"].get(str(h - 1))
            if below and below["hash"] != doc["blocks"][str(h)]["prev"]:
                raise ChainError("height %d does not link to height %d" % (h, h - 1))
        if 0 in hashes and hashes[0] != doc["genesis_hash"]:
            raise ChainError("block 0 is not the genesis block")
        super().__init__(hashes, max(hashes))

    def view(self, tip):
        """The same blocks as seen by a node whose tip is `tip`."""
        return _View(self._hashes, tip)


class RpcChain:
    def __init__(self, url, auth=None, timeout=20):
        self.url, self.auth, self.timeout = url, auth, timeout

    def _call(self, method, params):
        req = urllib.request.Request(self.url, data=json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
            headers={"Content-Type": "application/json"})
        if self.auth:
            req.add_header("Authorization", "Basic " + base64.b64encode(self.auth.encode()).decode())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                out = json.loads(r.read())
        except urllib.error.HTTPError as e:  # zcashd answers RPC errors with HTTP 500 and a JSON body
            out = json.loads(e.read())
        return out.get("result"), out.get("error")

    def tip_height(self):
        result, error = self._call("getblockcount", [])
        if error or not isinstance(result, int):
            raise ChainError("getblockcount failed: %s" % error)
        return result

    def hash_at(self, height):
        result, error = self._call("getblockhash", [height])
        return None if error else result
