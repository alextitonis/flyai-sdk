"""
Offline check of the fly.ai evidence for 2026-12-04 (ERC-8547 reference deployment), with no fly.ai code.

Needs only:  pip install pycryptodome dilithium-py opentimestamps
(Keccak-256 from pycryptodome, ML-DSA-65 / FIPS 204 from dilithium-py, the OpenTimestamps format from its own
library; none of them is fly.ai's. secp256k1 recovery and RLP are written out below.) Run it in this folder:
python verify.py

It checks, from the files here alone:
  0. every data file against SHA256SUMS, and that the stamped file still has its LF line endings
  1. every attestation: the canonical message, its trade lines -> entriesRoot, and the ML-DSA-65 signature
  2. the day tree: its leaf format, leaves recomputed from the messages (pq-leaf-v1) in the published order, the
     root, and every published proof (hashes and left/right flags at that position)
  3. the anchor: the signed transaction re-encodes to its pinned hash and recovers its sender; it calls
     FlyLogRoots.post(day, root, count) with that root; it succeeded in the pinned block; its Posted(day, root, flies)
     event is in the receipt (address, topics, data, log index, bloom); rootOf(day), read at the pinned block from
     the pinned contract, returns the same root
  4. Bitcoin: the stamped file names the root, the .ots proof (read to its last byte) commits to that file, and its
     Bitcoin attestation's merkle root matches block 979011's header, whose double SHA-256 is the pinned block hash
     and meets its own proof-of-work target

Every check must run: a missing library or an unreadable file is a failure, never a skip. The run passes only if
all EXPECTED checks ran and passed.

What it can't do offline: prove that the PINNED values and anchor/*.json are the chain's (read them again from any
Robinhood Chain RPC and compare), or that block 979011 is in the Bitcoin chain (any Bitcoin node or explorer).
"""
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).parent
DAY, UNIX_DAY = "2026-12-04", 20791

# Values this package claims, to re-read from any Robinhood Chain (4663) RPC and any Bitcoin explorer.
PINNED = {
    "chain_id": 4663,
    "contract": "0xd73082220034a009f51408d902bb0de7416644e1",          # FlyLogRoots (V1)
    "tx": "0xa00bb1a24e2ee1521aaa8daa22107062c00dc228af3af322ccdc40b125de0484",
    "block": 130707976,
    "block_hash": "0x7e37b98d399797b380c138b29370fde4492ea78137b0253114fa3b1bd848ff62",
    "log_index": 2,
    "rootof_block": 132432703,
    "btc_height": 979011,
    "btc_block": "000000000000000000002d1c39cd11460cd0e703e721b2863bc06d035fed1403",
}
CONTRACT = PINNED["contract"]
EXPECTED = 115               # fewer checks run = failure

failed, ran = 0, 0


def check(name, ok, detail=""):
    global failed, ran
    ran += 1
    failed += 0 if ok else 1
    print(("ok   " if ok else "FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))


def guarded(name, fn):
    """Run one check; any exception (bad JSON, missing field, truncated proof) is that check's failure."""
    try:
        ok = fn()
    except Exception as e:                                     # noqa: BLE001 - every failure must be counted
        check(name, False, f"{type(e).__name__}: {e}")
    else:
        check(name, bool(ok))


try:
    from Crypto.Hash import keccak
    from dilithium_py.ml_dsa import ML_DSA_65
except ImportError as e:
    print(f"FAIL missing library: {e.name}. pip install pycryptodome dilithium-py opentimestamps")
    sys.exit(1)


def k(b: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=b).digest()


def leaf(d: bytes) -> bytes:
    return k(b"\x00" + d)


def node(a: bytes, b: bytes) -> bytes:
    return k(b"\x01" + a + b)


def root_of(leaves: list) -> bytes:
    level = leaves or [leaf(b"fly.ai empty day")]          # this deployment's empty-day leaf (predates EMPTY_ROOT)
    while len(level) > 1:
        level = [node(level[i], level[i + 1]) if i + 1 < len(level) else level[i] for i in range(0, len(level), 2)]
    return level[0]


h = lambda b: "0x" + b.hex()
un = lambda s: bytes.fromhex(s[2:] if s.startswith("0x") else s)
qty = lambda s: int(s, 16)


def read_json(rel):
    return json.loads((HERE / rel).read_bytes().decode("utf-8"))


# RLP (only what an EIP-1559 transaction needs) ------------------------------------------------------------------------
def _len(n, off):
    if n < 56:
        return bytes([off + n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([off + 55 + len(b)]) + b


def rlp(x) -> bytes:
    if isinstance(x, list):
        body = b"".join(rlp(i) for i in x)
        return _len(len(body), 0xC0) + body
    if len(x) == 1 and x[0] < 0x80:
        return x
    return _len(len(x), 0x80) + x


def int_bytes(s: str) -> bytes:
    n = qty(s)
    return n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""


# secp256k1 public-key recovery (enough to name a transaction's sender) -----------------------------------------------
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def ec_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    lam = (3 * a[0] * a[0] * pow(2 * a[1], -1, P)) if a == b else ((b[1] - a[1]) * pow(b[0] - a[0], -1, P))
    x = (lam * lam - a[0] - b[0]) % P
    return x, (lam * (a[0] - x) - a[1]) % P


def ec_mul(p, n):
    r = None
    while n:
        if n & 1:
            r = ec_add(r, p)
        p, n = ec_add(p, p), n >> 1
    return r


def recover(msg_hash: bytes, r: int, s: int, y_parity: int) -> str:
    if not (0 < r < N and 0 < s <= N // 2):                   # canonical (low-s) signatures only
        raise ValueError("signature out of range")
    y = pow((r * r * r + 7) % P, (P + 1) // 4, P)
    if y % 2 != y_parity:
        y = P - y
    z, rinv = int.from_bytes(msg_hash, "big"), pow(r, -1, N)
    q = ec_add(ec_mul((r, y), s * rinv % N), ec_mul(G, (-z * rinv) % N))
    return "0x" + k(q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big"))[-20:].hex()


# 0. files -----------------------------------------------------------------------------------------------------------
def sums_ok():
    bad = []
    for line in (HERE / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        name = name.lstrip("*")
        if name == "verify.py":
            continue                                             # this script can't vouch for itself; see the README
        if hashlib.sha256((HERE / name).read_bytes()).hexdigest() != digest:
            bad.append(name)
    if bad:
        print("     changed: " + ", ".join(bad))
    return not bad


guarded("files: every data file matches SHA256SUMS", sums_ok)
txt = (HERE / "bitcoin/2026-12-04.txt").read_bytes()
check("files: the stamped file has LF line endings (a CRLF copy changes its hash; use git or an unconverted copy)",
      b"\r" not in txt)

# 1. attestations ---------------------------------------------------------------------------------------------------
atts = read_json("attestations.json")
check("attestations: 24 logs, one per fly", len(atts) == 24 and len({a["fly"] for a in atts}) == 24)
for a in atts:
    tag = f"fly {a['fly']}"
    # this deployment predates the ERC's message format: {v, kind "fly.ai trade log", fly, day, trades, root}
    canonical = json.dumps({"v": 1, "kind": "fly.ai trade log", "fly": a["fly"], "day": DAY, "trades": len(a["trades"]),
                            "root": a["root"]}, separators=(",", ":"))
    guarded(f"{tag}: canonical message", lambda: a["message"] == canonical and a["day"] == DAY)
    guarded(f"{tag}: trade lines hash to the signed root",
            lambda: h(root_of([leaf(l.encode()) for l in a["trades"]])) == a["root"])
    guarded(f"{tag}: ML-DSA-65 signature (FIPS 204, empty context)",
            lambda: a["alg"] == "ML-DSA-65" and ML_DSA_65.verify(un(a["public_key"]), a["message"].encode(), un(a["signature"])))

# 2. day tree --------------------------------------------------------------------------------------------------------
tree = read_json("day-tree.json")
by_fly = sorted(atts, key=lambda a: a["fly"])
leaves = [leaf(a["message"].encode()) for a in by_fly]
day_root = h(root_of(leaves))
check("day tree: leaf format is pq-leaf-v1, ordered by fly id",
      tree.get("leaf_format") == "pq-leaf-v1" and tree.get("order") == "by fly id")
check("day tree: published leaves are in fly-id order and match the recomputed ones, row by row",
      [e["fly"] for e in tree["leaves"]] == [a["fly"] for a in by_fly]
      and [e["leaf"] for e in tree["leaves"]] == [h(x) for x in leaves])
check(f"day tree: root {day_root[:14]}... recomputed", day_root == tree["root"])
for i, e in enumerate(tree["leaves"]):
    def proof_ok(e=e, i=i):
        x, idx, width = un(e["leaf"]), i, len(leaves)
        for p in e["proof"]:                                   # the left/right flags must follow the leaf's position
            while idx == width - 1 and idx % 2 == 0 and width > 1:   # a lone last node moves up without a sibling
                idx, width = idx // 2, (width + 1) // 2
            if p["left"] != (idx % 2 == 1):
                return False
            x = node(un(p["hash"]), x) if p["left"] else node(x, un(p["hash"]))
            idx, width = idx // 2, (width + 1) // 2
        return h(x) == day_root
    guarded(f"day tree: proof for fly {e['fly']} (position {i})", proof_ok)

# 3. anchor ----------------------------------------------------------------------------------------------------------
tx, rc, blk = read_json("anchor/tx.json"), read_json("anchor/receipt.json"), read_json("anchor/block.json")
call = read_json("anchor/rootOf-call.json")
sel = h(k(b"post(uint32,bytes32,uint32)")[:4])
data = tx["input"]


def tx_hash_ok():
    fields = [int_bytes(tx["chainId"]), int_bytes(tx["nonce"]), int_bytes(tx["maxPriorityFeePerGas"]),
              int_bytes(tx["maxFeePerGas"]), int_bytes(tx["gas"]), un(tx["to"]), int_bytes(tx["value"]), un(tx["input"]),
              [[un(x["address"]), [un(s) for s in x["storageKeys"]]] for x in tx["accessList"]]]
    signed = b"\x02" + rlp(fields + [int_bytes(tx["yParity"]), int_bytes(tx["r"]), int_bytes(tx["s"])])
    sender = recover(k(b"\x02" + rlp(fields)), qty(tx["r"]), qty(tx["s"]), qty(tx["yParity"]))
    return (tx["type"] == "0x2" and h(k(signed)) == tx["hash"] == PINNED["tx"]
            and sender == tx["from"].lower() == rc["from"].lower())


guarded("anchor: the signed EIP-1559 transaction re-encodes to its pinned hash and recovers its sender", tx_hash_ok)
check("anchor: tx is on Robinhood Chain and calls FlyLogRoots.post",
      qty(tx["chainId"]) == PINNED["chain_id"] and tx["to"].lower() == CONTRACT and data[:10] == sel)
check("anchor: post(day, root, count) carries this day, this root and 24 flies",
      len(data) == 202 and qty(data[10:74]) == UNIX_DAY and "0x" + data[74:138] == day_root and qty(data[138:202]) == len(atts))
check("anchor: the transaction succeeded, in the pinned block",
      rc["status"] == "0x1" and rc["transactionHash"] == tx["hash"] and rc["to"].lower() == CONTRACT
      and rc["blockHash"] == tx["blockHash"] == blk["hash"] == PINNED["block_hash"]
      and qty(rc["blockNumber"]) == qty(tx["blockNumber"]) == qty(blk["number"]) == PINNED["block"]
      and rc["transactionIndex"] == tx["transactionIndex"])
topic0 = h(k(b"Posted(uint32,bytes32,uint32)"))


def event_ok():
    (lg,) = [x for x in rc["logs"] if x["address"].lower() == CONTRACT]
    return (lg["topics"] == [topic0, "0x" + format(UNIX_DAY, "064x")]
            and lg["data"] == day_root + format(len(atts), "064x")
            and qty(lg["logIndex"]) == PINNED["log_index"] and lg["removed"] is False
            and lg["transactionHash"] == tx["hash"] and lg["blockHash"] == blk["hash"])


guarded("anchor: the receipt has one Posted(day, root, flies) event with this day, root and count at the pinned log index",
        event_ok)


def bloom_ok():
    bloom = int(rc["logsBloom"], 16)
    for item in [un(CONTRACT), un(topic0), un("0x" + format(UNIX_DAY, "064x"))]:
        d = k(item)
        for j in (0, 2, 4):
            if not bloom >> (((d[j] << 8) | d[j + 1]) & 2047) & 1:
                return False
    return True


guarded("anchor: the receipt's bloom contains the contract, the event and the day", bloom_ok)
check("anchor: rootOf(20791), called on the pinned contract and chain at the pinned block (after the post), returns the root",
      call["contract"].lower() == CONTRACT and call["chainId"] == PINNED["chain_id"] and call["function"] == "rootOf(uint32)"
      and call["selector"] == h(k(b"rootOf(uint32)")[:4]) and call["day"] == UNIX_DAY
      and call["calldata"] == call["selector"] + format(UNIX_DAY, "064x")
      and call["block"] == PINNED["rootof_block"] > PINNED["block"]
      and call["result"] == day_root)

# 4. Bitcoin ---------------------------------------------------------------------------------------------------------
check("bitcoin: the stamped file names this root and the contract",
      f"root {day_root}".encode() in txt and f"contract {CONTRACT}".encode() in txt and f"rootOf({UNIX_DAY})".encode() in txt)
header = bytes.fromhex((HERE / "bitcoin/block-979011.header.hex").read_text().strip())
info = read_json("bitcoin/block-979011.json")
bhash = hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()
check("bitcoin: block 979011's 80-byte header hashes to the pinned block hash",
      len(header) == 80 and bhash == info["id"] == PINNED["btc_block"] and info["height"] == PINNED["btc_height"])
header_merkle = header[36:68][::-1].hex()
check("bitcoin: the header's merkle root, previous block and time are the ones recorded",
      header_merkle == info["merkle_root"] and header[4:36][::-1].hex() == info["previousblockhash"]
      and int.from_bytes(header[68:72], "little") == info["timestamp"])
bits = int.from_bytes(header[72:76], "little")
check("bitcoin: the header meets its own proof-of-work target",
      int(bhash, 16) <= (bits & 0xFFFFFF) << (8 * ((bits >> 24) - 3)))
try:
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
    from opentimestamps.core.serialize import StreamDeserializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile
except ImportError as e:
    print(f"     missing library: {e.name}. pip install opentimestamps (it needs pycryptodomex too)")
    check("bitcoin: the .ots proof (read to its last byte) is for SHA-256 of the stamped file", False, "OpenTimestamps not importable")
    check("bitcoin: a Bitcoin attestation at height 979011 whose merkle root matches the header", False, "not run")
else:
    hits = []

    def ots_ok():
        with open(HERE / "bitcoin/2026-12-04.txt.ots", "rb") as f:
            ots = DetachedTimestampFile.deserialize(StreamDeserializationContext(f))
            if f.read():
                raise ValueError("bytes after the end of the proof")
        hits.extend((m, a) for m, a in ots.timestamp.all_attestations() if isinstance(a, BitcoinBlockHeaderAttestation))
        return ots.file_digest == hashlib.sha256(txt).digest()

    guarded("bitcoin: the .ots proof (read to its last byte) is for SHA-256 of the stamped file", ots_ok)
    guarded("bitcoin: a Bitcoin attestation at height 979011 whose merkle root matches the header",
            lambda: any(a.height == PINNED["btc_height"] and m[::-1].hex() == header_merkle for m, a in hits))

if ran != EXPECTED:
    check(f"all {EXPECTED} checks ran", False, f"{ran} ran")
print(f"all ok ({ran} checks)" if not failed else f"{failed} FAILED of {ran}")
sys.exit(1 if failed else 0)
