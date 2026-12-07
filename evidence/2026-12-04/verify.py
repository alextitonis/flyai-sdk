"""
Offline check of the fly.ai evidence for 2026-12-04 (ERC-8547 reference deployment), with no fly.ai code.

Needs only:  pip install pycryptodome dilithium-py opentimestamps
(Keccak-256 from pycryptodome, ML-DSA-65 / FIPS 204 from dilithium-py, the OpenTimestamps format from its own
library; none of them is fly.ai's. secp256k1 recovery and RLP are written out below.) Run it in this folder:
python verify.py

It checks, from the files here alone:
  0. SHA256SUMS lists exactly the files here, every data file matches it, and the stamped file has LF line endings
  1. every attestation: the canonical message, its trade lines -> entriesRoot, and the ML-DSA-65 signature
  2. the day tree: its leaf format, leaves recomputed from the messages (pq-leaf-v1) in the published order, the
     root, and every published proof (hashes and left/right flags at that position)
  3. the anchor: every RPC field has its JSON type and EIP-1474 encoding; the signed transaction re-encodes to its
     pinned hash and recovers its sender (low-s, parity 0 or 1, v = yParity); it calls FlyLogRoots.post(day, root,
     count) with that root; it succeeded in the pinned block; its Posted(day, root, flies) event is in the receipt
     (address, topics, data, log index, transaction index, block) and the bloom is exactly the one its logs make;
     rootOf(day), read at the pinned block from the pinned contract, returns the same root
  4. Bitcoin: the stamped file names the root, the .ots proof (read to its last byte) commits to that file, and its
     Bitcoin attestation's merkle root matches block 979011's header, whose double SHA-256 is the pinned block hash
     and meets its own proof-of-work target

Every check has its own name and must run: a missing library, an unreadable or malformed file, or a wrong JSON type
is that check's failure, never a skip or a crash. The run passes only if all EXPECTED checks ran, with unique names,
and passed.

What it can't do offline: prove that the PINNED values and anchor/*.json are the chain's (read them again from any
Robinhood Chain RPC and compare), that block 979011 is in the Bitcoin chain (any Bitcoin node or explorer), or that
this script is the published one (compare it with the pinned commit; a changed script can print anything).
"""
import hashlib
import json
import pathlib
import re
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
FILES = ["README.md", "verify.py", "attestations.json", "day-tree.json", "anchor/block.json", "anchor/receipt.json",
         "anchor/rootOf-call.json", "anchor/tx.json", "bitcoin/2026-12-04.txt", "bitcoin/2026-12-04.txt.ots",
         "bitcoin/block-979011.header.hex", "bitcoin/block-979011.json"]
EXPECTED = 119               # fewer (or more) checks run = failure

failed, names = 0, []


def check(name, ok, detail=""):
    global failed
    names.append(name)
    failed += 0 if ok else 1
    print(("ok   " if ok else "FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))


def guarded(name, fn):
    """Run one check; any exception (bad JSON, missing field, wrong type, truncated proof) is that check's failure."""
    try:
        ok = fn()
    except Exception as e:                                     # noqa: BLE001 - every failure must be counted
        check(name, False, f"{type(e).__name__}: {e}")
    else:
        check(name, ok is True, "" if ok is True else "predicate did not hold")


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


# strict JSON values (EIP-1474 encodings) ------------------------------------------------------------------------------
QTY = re.compile(r"0x(0|[1-9a-f][0-9a-f]*)")
DATA = re.compile(r"0x(?:[0-9a-f]{2})*")
H32 = re.compile(r"0x[0-9a-f]{64}")
ADDR = re.compile(r"0x[0-9a-f]{40}")


def qty(s) -> int:
    """An EIP-1474 quantity: lowercase hex, no leading zeros ("0x0" for zero)."""
    if not (isinstance(s, str) and QTY.fullmatch(s)):
        raise ValueError(f"not a quantity: {s!r}")
    return int(s, 16)


def data(s, pattern=DATA) -> bytes:
    if not (isinstance(s, str) and pattern.fullmatch(s)):
        raise ValueError(f"not {pattern.pattern}: {str(s)[:20]!r}")
    return bytes.fromhex(s[2:])


def integer(x) -> int:
    if type(x) is not int:                                     # rejects 4663.0, True and "4663"
        raise ValueError(f"not a JSON integer: {x!r}")
    return x


h = lambda b: "0x" + b.hex()
_cache = {}


def load(rel):
    """A JSON file, parsed once; a broken one raises in every check that uses it."""
    if rel not in _cache:
        try:
            _cache[rel] = json.loads((HERE / rel).read_bytes().decode("utf-8"))
        except Exception as e:                                 # noqa: BLE001
            _cache[rel] = e
    if isinstance(_cache[rel], Exception):
        raise _cache[rel]
    return _cache[rel]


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


def int_bytes(n: int) -> bytes:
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
    """The sender's address; raises on anything libsecp256k1 would refuse (EIP-2 low s, parity, off-curve r)."""
    if len(msg_hash) != 32 or y_parity not in (0, 1) or not (0 < r < N) or not (0 < s <= N // 2):
        raise ValueError("signature or digest out of range")
    y = pow((r * r * r + 7) % P, (P + 1) // 4, P)
    if y * y % P != (r * r * r + 7) % P:
        raise ValueError("r is not the x of a curve point")
    if y % 2 != y_parity:
        y = P - y
    z, rinv = int.from_bytes(msg_hash, "big"), pow(r, -1, N)
    q = ec_add(ec_mul((r, y), s * rinv % N), ec_mul(G, (-z * rinv) % N))
    if q is None:
        raise ValueError("recovered the point at infinity")
    return "0x" + k(q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big"))[-20:].hex()


def bloom_of(logs) -> int:
    bloom = 0
    for lg in logs:
        for item in [data(lg["address"], ADDR)] + [data(t, H32) for t in lg["topics"]]:
            d = k(item)
            for j in (0, 2, 4):
                bloom |= 1 << (((d[j] << 8) | d[j + 1]) & 2047)
    return bloom


# 0. files -----------------------------------------------------------------------------------------------------------
def manifest():
    rows = {}
    for line in (HERE / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) \*(\S+)", line)
        if not m or m.group(2) in rows:
            raise ValueError(f"bad or repeated row: {line[:80]!r}")
        rows[m.group(2)] = m.group(1)
    return rows


def manifest_set_ok():
    here = sorted(str(p.relative_to(HERE)).replace("\\", "/") for p in HERE.rglob("*")
                  if p.is_file() and p.name != "SHA256SUMS" and "__pycache__" not in p.parts)
    return sorted(manifest()) == sorted(FILES) == here


def sums_ok():
    bad = [n for n, dg in manifest().items() if n != "verify.py"           # the script can't vouch for itself
           and hashlib.sha256((HERE / n).read_bytes()).hexdigest() != dg]
    if bad:
        print("     changed: " + ", ".join(bad))
    return not bad


guarded("files: SHA256SUMS lists exactly the package's files, one well-formed row each", manifest_set_ok)
guarded("files: every data file matches SHA256SUMS", sums_ok)
guarded("files: the stamped file has LF line endings (a CRLF copy changes its hash; use git or an unconverted copy)",
        lambda: b"\r" not in (HERE / "bitcoin/2026-12-04.txt").read_bytes())

# 1. attestations ---------------------------------------------------------------------------------------------------
def atts_ok():
    a = load("attestations.json")
    return (type(a) is list and len(a) == 24 and all(type(x) is dict for x in a)
            and len({integer(x["fly"]) for x in a}) == 24
            and all(type(x["trades"]) is list and all(type(l) is str for l in x["trades"]) for x in a))


guarded("attestations: 24 logs, one per fly, with integer fly ids and string trade lines", atts_ok)
try:
    atts = [a for a in load("attestations.json") if type(a) is dict]
except Exception:                                              # noqa: BLE001 - counted above; fewer checks will run
    atts = []
for n, a in enumerate(atts):
    tag = f"attestation {n} (fly {a.get('fly')!r})"

    def canonical_ok(a=a):
        msg = json.dumps({"v": 1, "kind": "fly.ai trade log", "fly": integer(a["fly"]), "day": DAY, "trades": len(a["trades"]),
                          "root": a["root"]}, separators=(",", ":"))
        return a["message"] == msg and a["day"] == DAY and H32.fullmatch(a["root"]) is not None

    guarded(f"{tag}: canonical message", canonical_ok)
    guarded(f"{tag}: trade lines hash to the signed root",
            lambda a=a: h(root_of([leaf(l.encode()) for l in a["trades"]])) == a["root"])
    guarded(f"{tag}: ML-DSA-65 signature (FIPS 204, empty context)",
            lambda a=a: a["alg"] == "ML-DSA-65"
            and ML_DSA_65.verify(data(a["public_key"]), a["message"].encode(), data(a["signature"])) is True)

# 2. day tree --------------------------------------------------------------------------------------------------------
by_fly = sorted(atts, key=lambda a: a["fly"] if type(a.get("fly")) is int else -1)
try:
    leaves = [leaf(a["message"].encode()) for a in by_fly]
    day_root = h(root_of(leaves))
except Exception:                                              # noqa: BLE001 - the attestation checks already failed
    leaves, day_root = [], None
guarded("day tree: leaf format is pq-leaf-v1, ordered by fly id",
        lambda: load("day-tree.json")["leaf_format"] == "pq-leaf-v1" and load("day-tree.json")["order"] == "by fly id")
guarded("day tree: published leaves are in fly-id order and match the recomputed ones, row by row",
        lambda: [integer(e["fly"]) for e in load("day-tree.json")["leaves"]] == [a["fly"] for a in by_fly]
        and [e["leaf"] for e in load("day-tree.json")["leaves"]] == [h(x) for x in leaves] and len(leaves) == 24)
guarded("day tree: root recomputed from the messages", lambda: day_root is not None and day_root == load("day-tree.json")["root"])
try:
    tree_rows = list(load("day-tree.json")["leaves"])
except Exception:                                              # noqa: BLE001
    tree_rows = []
for i, e in enumerate(tree_rows):
    def proof_ok(e=e, i=i):
        x, idx, width = data(e["leaf"], H32), i, len(leaves)
        for p in e["proof"]:                                   # the left/right flags must follow the leaf's position
            while idx == width - 1 and idx % 2 == 0 and width > 1:   # a lone last node moves up without a sibling
                idx, width = idx // 2, (width + 1) // 2
            if type(p["left"]) is not bool or p["left"] != (idx % 2 == 1):
                return False
            x = node(data(p["hash"], H32), x) if p["left"] else node(x, data(p["hash"], H32))
            idx, width = idx // 2, (width + 1) // 2
        return h(x) == day_root
    guarded(f"day tree: proof at position {i} (fly {e.get('fly')!r})", proof_ok)

# 3. anchor ----------------------------------------------------------------------------------------------------------
tx = lambda: load("anchor/tx.json")
rc = lambda: load("anchor/receipt.json")
blk = lambda: load("anchor/block.json")
call = lambda: load("anchor/rootOf-call.json")
topic0 = h(k(b"Posted(uint32,bytes32,uint32)"))


def tx_fields_ok():
    t = tx()
    for f in ("blockNumber", "blockTimestamp", "gas", "gasPrice", "maxFeePerGas", "maxPriorityFeePerGas", "nonce",
              "transactionIndex", "value", "type", "chainId", "v", "r", "s", "yParity"):
        qty(t[f])
    for f in ("blockHash", "hash"):
        data(t[f], H32)
    for f in ("from", "to"):
        data(t[f], ADDR)
    data(t["input"])
    return type(t["accessList"]) is list and t["accessList"] == [] and t["type"] == "0x2" and qty(t["v"]) == qty(t["yParity"])


def tx_hash_ok():
    t = tx()
    fields = [int_bytes(qty(t["chainId"])), int_bytes(qty(t["nonce"])), int_bytes(qty(t["maxPriorityFeePerGas"])),
              int_bytes(qty(t["maxFeePerGas"])), int_bytes(qty(t["gas"])), data(t["to"], ADDR), int_bytes(qty(t["value"])),
              data(t["input"]), []]
    signed = b"\x02" + rlp(fields + [int_bytes(qty(t["yParity"])), int_bytes(qty(t["r"])), int_bytes(qty(t["s"]))])
    sender = recover(k(b"\x02" + rlp(fields)), qty(t["r"]), qty(t["s"]), qty(t["yParity"]))
    return h(k(signed)) == t["hash"] == PINNED["tx"] and sender == t["from"] == rc()["from"]


def receipt_fields_ok():
    r = rc()
    for f in ("blockNumber", "cumulativeGasUsed", "effectiveGasPrice", "gasUsed", "status", "transactionIndex", "type"):
        qty(r[f])
    data(r["logsBloom"])
    if len(r["logsBloom"]) != 2 + 512 or type(r["logs"]) is not list or r["contractAddress"] is not None:
        return False
    for lg in r["logs"]:
        data(lg["address"], ADDR), data(lg["data"]), data(lg["transactionHash"], H32), data(lg["blockHash"], H32)
        qty(lg["logIndex"]), qty(lg["transactionIndex"]), qty(lg["blockNumber"])
        if type(lg["topics"]) is not list or type(lg["removed"]) is not bool:
            return False
    return True


def block_fields_ok():
    b = blk()
    qty(b["number"]), qty(b["timestamp"])
    return all(H32.fullmatch(b[f]) for f in ("hash", "parentHash", "stateRoot", "transactionsRoot", "receiptsRoot"))


guarded("anchor: tx.json fields have their EIP-1474 encodings, an empty access list and v = yParity", tx_fields_ok)
guarded("anchor: receipt.json and its logs have their EIP-1474 encodings and JSON types", receipt_fields_ok)
guarded("anchor: block.json fields have their EIP-1474 encodings", block_fields_ok)
guarded("anchor: the signed EIP-1559 transaction re-encodes to its pinned hash and recovers its sender", tx_hash_ok)
guarded("anchor: tx is on Robinhood Chain and calls FlyLogRoots.post",
        lambda: qty(tx()["chainId"]) == PINNED["chain_id"] and tx()["to"] == CONTRACT
        and tx()["input"][:10] == h(k(b"post(uint32,bytes32,uint32)")[:4]))
guarded("anchor: post(day, root, count) carries this day, this root and 24 flies",
        lambda: len(tx()["input"]) == 202 and int(tx()["input"][10:74], 16) == UNIX_DAY
        and "0x" + tx()["input"][74:138] == day_root and int(tx()["input"][138:202], 16) == len(atts) == 24)
guarded("anchor: the transaction succeeded, in the pinned block, and receipt, transaction and block agree",
        lambda: rc()["status"] == "0x1" and rc()["transactionHash"] == tx()["hash"] and rc()["to"] == CONTRACT
        and rc()["type"] == tx()["type"] and rc()["transactionIndex"] == tx()["transactionIndex"]
        and rc()["blockHash"] == tx()["blockHash"] == blk()["hash"] == PINNED["block_hash"]
        and qty(rc()["blockNumber"]) == qty(tx()["blockNumber"]) == qty(blk()["number"]) == PINNED["block"]
        and tx()["blockTimestamp"] == blk()["timestamp"])


def event_ok():
    (lg,) = [x for x in rc()["logs"] if x["address"] == CONTRACT]
    return (lg["topics"] == [topic0, "0x" + format(UNIX_DAY, "064x")]
            and lg["data"] == day_root + format(24, "064x")
            and qty(lg["logIndex"]) == PINNED["log_index"] and lg["removed"] is False
            and lg["transactionHash"] == tx()["hash"] and lg["blockHash"] == blk()["hash"]
            and lg["transactionIndex"] == tx()["transactionIndex"] and lg["blockNumber"] == tx()["blockNumber"]
            and lg.get("blockTimestamp", blk()["timestamp"]) == blk()["timestamp"])


guarded("anchor: the receipt has one Posted(day, root, flies) event with this day, root and count at the pinned log index",
        event_ok)
guarded("anchor: the receipt's bloom is exactly the bloom of its logs", lambda: int(rc()["logsBloom"], 16) == bloom_of(rc()["logs"]))
guarded("anchor: rootOf(20791), called on the pinned contract and chain at the pinned block (after the post), returns the root",
        lambda: data(call()["contract"].lower(), ADDR) == data(CONTRACT, ADDR) and integer(call()["chainId"]) == PINNED["chain_id"]
        and call()["function"] == "rootOf(uint32)" and call()["selector"] == h(k(b"rootOf(uint32)")[:4])
        and integer(call()["day"]) == UNIX_DAY and call()["calldata"] == call()["selector"] + format(UNIX_DAY, "064x")
        and integer(call()["block"]) == PINNED["rootof_block"] > PINNED["block"]
        and data(call()["result"], H32) is not None and call()["result"] == day_root)

# 4. Bitcoin ---------------------------------------------------------------------------------------------------------
txt = lambda: (HERE / "bitcoin/2026-12-04.txt").read_bytes()
header = lambda: bytes.fromhex((HERE / "bitcoin/block-979011.header.hex").read_text(encoding="ascii").strip())
info = lambda: load("bitcoin/block-979011.json")
bhash = lambda: hashlib.sha256(hashlib.sha256(header()).digest()).digest()[::-1].hex()
header_merkle = lambda: header()[36:68][::-1].hex()
guarded("bitcoin: the stamped file names this root and the contract",
        lambda: day_root is not None and f"root {day_root}".encode() in txt() and f"contract {CONTRACT}".encode() in txt()
        and f"rootOf({UNIX_DAY})".encode() in txt())
guarded("bitcoin: block 979011's 80-byte header hashes to the pinned block hash",
        lambda: len(header()) == 80 and bhash() == info()["id"] == PINNED["btc_block"] and integer(info()["height"]) == PINNED["btc_height"])
guarded("bitcoin: the header's merkle root, previous block and time are the ones recorded",
        lambda: header_merkle() == info()["merkle_root"] and header()[4:36][::-1].hex() == info()["previousblockhash"]
        and int.from_bytes(header()[68:72], "little") == integer(info()["timestamp"]))


def pow_ok():
    bits = int.from_bytes(header()[72:76], "little")
    return int(bhash(), 16) <= (bits & 0xFFFFFF) << (8 * ((bits >> 24) - 3))


guarded("bitcoin: the header meets its own proof-of-work target", pow_ok)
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
        return ots.file_digest == hashlib.sha256(txt()).digest()

    guarded("bitcoin: the .ots proof (read to its last byte) is for SHA-256 of the stamped file", ots_ok)
    guarded("bitcoin: a Bitcoin attestation at height 979011 whose merkle root matches the header",
            lambda: any(a.height == PINNED["btc_height"] and m[::-1].hex() == header_merkle() for m, a in hits))

if len(names) != EXPECTED:
    check(f"all {EXPECTED} checks ran", False, f"{len(names)} ran")
if len(set(names)) != len(names):
    check("every check has its own name", False, "repeated: " + ", ".join(sorted({n for n in names if names.count(n) > 1}))[:200])
print(f"all ok ({len(names)} checks)" if not failed else f"{failed} FAILED of {len(names)}")
sys.exit(1 if failed else 0)
