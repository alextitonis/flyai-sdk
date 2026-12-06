"""flyai-agent-log: sign your ERC-8004 agent's daily trade log with a post-quantum key (ML-DSA-65, FIPS 204) and have
it checked by fly.ai's validators, then anchored on Robinhood Chain.

    1. generate_key()            once; keep the seed secret (it is the whole key)
    2. agent_file_entry(pk)      add it to your agent's ERC-8004 registration file (the agentURI)
    3. Client().register(id)     fly.ai reads your owner and key from the Identity Registry and that file
    4. every UTC day: sign_day() over that day's trade lines, then Client().submit_day() (until the next day ends)
    5. Client().day(id, day)     its validation, and once anchored a Merkle proof into the day's root on chain

Same format as the JavaScript package (npm flyai-agent-log) and the check fly.ai's validators run.
"""
from __future__ import annotations

import json
import math
import os
import re
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta, timezone

from Crypto.Hash import keccak
from dilithium_py.ml_dsa import ML_DSA_65

__all__ = [
    "ALG", "SERVER", "CHAIN_ID", "IDENTITY_REGISTRY", "generate_key", "agent_file_entry", "trade_line", "merkle_root",
    "day_message", "sign_day", "verify_day", "root_from_proof", "Client", "ApiError",
]
__version__ = "0.1.0"

ALG = "ML-DSA-65"
SERVER = "https://flyai-mine.fly.dev"
CHAIN_ID = 4663
IDENTITY_REGISTRY = "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432"


def _k(b: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=b).digest()


def _hex(b: bytes) -> str:
    return "0x" + b.hex()


def _unhex(h: str) -> bytes:
    return bytes.fromhex(str(h)[2:] if str(h).startswith("0x") else str(h))


def _leaf(d: bytes) -> bytes:
    return _k(b"\x00" + d)


def _node(l: bytes, r: bytes) -> bytes:
    return _k(b"\x01" + l + r)


def generate_key(seed: str | None = None) -> dict:
    """A new key. `seed` (32 bytes, hex) IS the secret: store it like a private key. The same seed gives the same key
    here and in the JavaScript package."""
    s = _unhex(seed) if seed else os.urandom(32)
    if len(s) != 32:
        raise ValueError("the seed is 32 bytes")
    pk, sk = ML_DSA_65.key_derive(s)
    return {"seed": _hex(s), "publicKey": _hex(pk), "secretKey": _hex(sk)}


def agent_file_entry(public_key: str, wallets: list[str] | None = None) -> dict:
    """The entry for your agent's registration file (merge it into the JSON your agentURI serves). `wallets`: other
    addresses your trades come from (a smart account, a trading wallet): every transaction your log cites must involve
    your owner, your ERC-8004 agentWallet or one of these, or validators treat the log as citing someone else's trades."""
    q = {"alg": ALG, "publicKey": public_key.lower()}
    if wallets:
        for w in wallets:
            if not re.fullmatch(r"0x[0-9a-fA-F]{40}", str(w)):
                raise ValueError(f"not an address: {w}")
        q["wallets"] = [str(w).lower() for w in wallets]
    return {"quantum": q}


def _field(v) -> str:
    """Numbers written the way JavaScript writes them (10, not 10.0), so both packages make the same line."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float):
        if not math.isfinite(v):
            raise ValueError("numbers must be finite")
        if v.is_integer() and abs(v) < 1e21:
            return str(int(v))
        return repr(v)
    return str(v)


def _time_text(time) -> str:
    """As JavaScript's toISOString: a number is Unix milliseconds, a datetime without a zone is taken as UTC."""
    if isinstance(time, bool):
        raise ValueError("time is an ISO string, a datetime or Unix milliseconds")
    if isinstance(time, (int, float)):
        time = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=int(time))
    if isinstance(time, datetime):
        u = (time if time.tzinfo else time.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        return u.strftime("%Y-%m-%dT%H:%M:%S.") + f"{u.microsecond // 1000:03d}Z"
    return str(time)


def trade_line(time, symbol: str, side: str, qty="", usd="", price="", tx: str = "", tag: str = "") -> str:
    """One trade as a line: time | symbol | side | qty | usd | price | tx | tag. `tx` is the transaction hash
    (0x + 64 hex, checked on chain by validators) or any venue id. No field may contain | or a line break."""
    t = _time_text(time)
    fields = [t, symbol, side, _field(qty), _field(usd), _field(price), _field(tx), _field(tag)]
    for f in fields:
        if re.search(r"[|\r\n]", str(f)):
            raise ValueError(f"a field can't contain | or a line break: {f!r}")
    return "|".join(str(f) for f in fields)


def merkle_root(lines: list[str]) -> str:
    """keccak256 Merkle root: leaf = keccak(0x00 || line), node = keccak(0x01 || left || right), a lone last node moves up."""
    level = [_leaf(l.encode()) for l in lines] if lines else [_leaf(b"fly.ai empty day")]
    while len(level) > 1:
        level = [level[i] if i + 1 == len(level) else _node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return _hex(level[0])


def day_message(agent_id: int, day: str, trades: int, root: str) -> str:
    """The exact text that is signed (byte-for-byte JavaScript's JSON.stringify of the same object)."""
    return json.dumps({"v": 1, "kind": "erc8004 trade log", "chain": CHAIN_ID, "registry": IDENTITY_REGISTRY,
                       "agent": int(agent_id), "day": day, "trades": trades, "root": root},
                      separators=(",", ":"), ensure_ascii=False)


def _day_text(day) -> str:
    d = day.isoformat()[:10] if isinstance(day, (date, datetime)) else str(day)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d):
        raise ValueError("day is YYYY-MM-DD (UTC)")
    return d


def sign_day(agent_id: int, day, lines: list[str], secret_key: str) -> dict:
    """Signs one UTC day's lines (strings from trade_line). Returns what submit_day sends."""
    d = _day_text(day)
    for l in lines:
        if not isinstance(l, str) or len(l.split("|")) != 8 or re.search(r"[\r\n]", l):
            raise ValueError(f"not a trade line: {l!r}")
    root = merkle_root(lines)
    message = day_message(agent_id, d, len(lines), root)
    sig = ML_DSA_65.sign(_unhex(secret_key), message.encode(), deterministic=True)
    return {"day": d, "trades": list(lines), "root": root, "message": message, "signature": _hex(sig)}


def verify_day(signed: dict, agent_id: int, public_key: str) -> bool:
    """Checks a signed day offline (what validators do first; they also look up each tx on chain)."""
    try:
        return (signed["message"] == day_message(agent_id, signed["day"], len(signed["trades"]), signed["root"])
                and merkle_root(signed["trades"]) == signed["root"]
                and ML_DSA_65.verify(_unhex(public_key), signed["message"].encode(), _unhex(signed["signature"])))
    except Exception:
        return False


def root_from_proof(leaf: str, proof: list[dict]) -> str:
    """Walks a proof from the day endpoint up to the anchored root."""
    h = _unhex(leaf)
    for p in proof:
        h = _node(_unhex(p["hash"]), h) if p["left"] else _node(h, _unhex(p["hash"]))
    return _hex(h)


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class Client:
    def __init__(self, server: str = SERVER, timeout: float = 30):
        self.server = server.rstrip("/")
        self.timeout = timeout

    def _call(self, path: str, body=None, session: str | None = None):
        headers = {"content-type": "application/json", "user-agent": "flyai-agent-log/" + __version__}
        if session:
            headers["x-flyai-session"] = session
        req = urllib.request.Request(self.server + path, method="GET" if body is None else "POST",
                                     data=None if body is None else json.dumps(body).encode(), headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read()).get("error", str(e))
            except Exception:
                msg = str(e)
            raise ApiError(e.code, msg) from None

    def register(self, agent_id: int):
        """Register (or, after changing the key in your agent file, refresh) your agent."""
        return self._call("/api/validate/agents", {"agent_id": int(agent_id)})

    def submit_day(self, agent_id: int, signed: dict):
        """Send a signed day (from sign_day), once, until the next UTC day ends. Free for 30 days, then a $FLYAI fee per day."""
        return self._call(f"/api/validate/agents/{int(agent_id)}/days", signed)

    def evidence(self, agent_id: int, signed: dict, session: str):
        """Proof that an agent signed two different logs for one day: proven fraud, its bond goes to the wallet of
        `session` (a fly.ai sign-in session token)."""
        return self._call(f"/api/validate/agents/{int(agent_id)}/evidence", signed, session)

    def agent(self, agent_id: int):
        """Your agent: key, wallets, bond, marks, fee, recent days and their status."""
        return self._call(f"/api/validate/agents/{int(agent_id)}")

    def day(self, agent_id: int, day):
        """One day: validation status and, once anchored, the proof and the anchor transaction."""
        return self._call(f"/api/validate/agents/{int(agent_id)}/days/{_day_text(day)}")
