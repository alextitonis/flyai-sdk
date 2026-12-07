"""
Offline check of the fly.ai evidence for 2026-12-04 (ERC-8547 reference deployment), with no fly.ai code.

Needs only:  pip install pycryptodome dilithium-py opentimestamps
(Keccak-256 from pycryptodome, ML-DSA-65 / FIPS 204 from dilithium-py, the OpenTimestamps format from its own
library; none of them is fly.ai's.) Run it in this folder:  python verify.py

It checks, from the files here alone:
  1. every attestation: the canonical message, its trade lines -> entriesRoot, and the ML-DSA-65 signature
  2. the day tree: leaves recomputed from the messages (pq-leaf-v1), the root, and every published proof
  3. the anchor: the transaction calls FlyLogRoots.post(day, root, count) with that root, it succeeded, and
     rootOf(day) read at a pinned block returns the same root
  4. Bitcoin: the stamped file names the root, the .ots proof commits to that file, and its Bitcoin attestation's
     merkle root matches block 979011's header, whose double SHA-256 is the block hash

What it can't do offline: prove that tx.json / receipt.json / block.json are the chain's (read them again from any
Robinhood Chain RPC and compare), or that block 979011 is in the Bitcoin chain (any Bitcoin node or explorer).
"""
import hashlib
import json
import pathlib
import sys

from Crypto.Hash import keccak
from dilithium_py.ml_dsa import ML_DSA_65

HERE = pathlib.Path(__file__).parent
DAY, UNIX_DAY = "2026-12-04", 20791
CONTRACT = "0xd73082220034a009f51408d902bb0de7416644e1"
failed = 0


def check(name, ok, detail=""):
    global failed
    failed += 0 if ok else 1
    print(("ok   " if ok else "FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))


def k(b: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=b).digest()


def leaf(d: bytes) -> bytes:
    return k(b"\x00" + d)


def node(a: bytes, b: bytes) -> bytes:
    return k(b"\x01" + a + b)


def root_of(leaves: list[bytes]) -> bytes:
    level = leaves or [leaf(b"fly.ai empty day")]          # this deployment's empty-day leaf (predates EMPTY_ROOT)
    while len(level) > 1:
        level = [node(level[i], level[i + 1]) if i + 1 < len(level) else level[i] for i in range(0, len(level), 2)]
    return level[0]


h = lambda b: "0x" + b.hex()
un = lambda s: bytes.fromhex(s[2:] if s.startswith("0x") else s)

# 1. attestations ---------------------------------------------------------------------------------------------------
atts = json.loads((HERE / "attestations.json").read_text())
for a in atts:
    tag = f"fly {a['fly']}"
    # this deployment predates the ERC's message format: {v, kind "fly.ai trade log", fly, day, trades, root}
    canonical = json.dumps({"v": 1, "kind": "fly.ai trade log", "fly": a["fly"], "day": DAY, "trades": len(a["trades"]), "root": a["root"]},
                           separators=(",", ":"))
    check(f"{tag}: canonical message", a["message"] == canonical and a["day"] == DAY)
    check(f"{tag}: trade lines hash to the signed root", h(root_of([leaf(l.encode()) for l in a["trades"]])) == a["root"])
    check(f"{tag}: ML-DSA-65 signature (FIPS 204, empty context)",
          a["alg"] == "ML-DSA-65" and ML_DSA_65.verify(un(a["public_key"]), a["message"].encode(), un(a["signature"])))

# 2. day tree --------------------------------------------------------------------------------------------------------
tree = json.loads((HERE / "day-tree.json").read_text())
leaves = [leaf(a["message"].encode()) for a in sorted(atts, key=lambda a: a["fly"])]
day_root = h(root_of(leaves))
check("day tree: leaves recomputed from the messages match the published ones",
      [h(x) for x in leaves] == [e["leaf"] for e in sorted(tree["leaves"], key=lambda e: e["fly"])])
check(f"day tree: root {day_root[:14]}... recomputed", day_root == tree["root"])
for e in tree["leaves"]:
    x = un(e["leaf"])
    for p in e["proof"]:
        x = node(un(p["hash"]), x) if p["left"] else node(x, un(p["hash"]))
    check(f"day tree: proof for fly {e['fly']}", h(x) == day_root)

# 3. anchor ----------------------------------------------------------------------------------------------------------
tx = json.loads((HERE / "anchor/tx.json").read_text())
rc = json.loads((HERE / "anchor/receipt.json").read_text())
blk = json.loads((HERE / "anchor/block.json").read_text())
call = json.loads((HERE / "anchor/rootOf-call.json").read_text())
sel = h(k(b"post(uint32,bytes32,uint32)")[:4])
data = tx["input"]
check("anchor: tx calls FlyLogRoots.post", tx["to"].lower() == CONTRACT and data[:10] == sel)
check("anchor: post(day, root, count) carries this day, this root and 24 flies",
      int(data[10:74], 16) == UNIX_DAY and "0x" + data[74:138] == day_root and int(data[138:202], 16) == len(atts))
check("anchor: the transaction succeeded, in the block given", rc["status"] == "0x1" and rc["blockHash"] == blk["hash"]
      and rc["transactionHash"] == tx["hash"])
check("anchor: rootOf(20791) at the pinned block returns the root",
      call["calldata"] == h(k(b"rootOf(uint32)")[:4]) + format(UNIX_DAY, "064x") and "0x" + call["result"][2:66] == day_root)

# 4. Bitcoin ---------------------------------------------------------------------------------------------------------
txt = (HERE / "bitcoin/2026-12-04.txt").read_bytes()
check("bitcoin: the stamped file names this root and the contract",
      f"root {day_root}".encode() in txt and f"contract {CONTRACT}".encode() in txt and f"rootOf({UNIX_DAY})".encode() in txt)
header = bytes.fromhex((HERE / "bitcoin/block-979011.header.hex").read_text().strip())
info = json.loads((HERE / "bitcoin/block-979011.json").read_text())
check("bitcoin: block 979011's header hashes to its block hash", hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex() == info["id"])
header_merkle = header[36:68][::-1].hex()
check("bitcoin: the header's merkle root is the one recorded", header_merkle == info["merkle_root"])
try:
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
    from opentimestamps.core.serialize import StreamDeserializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile
    with open(HERE / "bitcoin/2026-12-04.txt.ots", "rb") as f:
        ots = DetachedTimestampFile.deserialize(StreamDeserializationContext(f))
    check("bitcoin: the .ots proof is for SHA-256 of the stamped file", ots.file_digest == hashlib.sha256(txt).digest())
    hits = [(msg, att) for msg, att in ots.timestamp.all_attestations() if isinstance(att, BitcoinBlockHeaderAttestation)]
    check("bitcoin: a Bitcoin attestation at height 979011 whose merkle root matches the header",
          any(att.height == 979011 and msg[::-1].hex() == header_merkle for msg, att in hits), f"{len(hits)} bitcoin attestations")
except ImportError:
    print("skip bitcoin .ots check: pip install opentimestamps (or run `ots verify bitcoin/2026-12-04.txt.ots`)")

print("all ok" if not failed else f"{failed} FAILED")
sys.exit(1 if failed else 0)
