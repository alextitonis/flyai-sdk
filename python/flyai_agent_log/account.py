"""flyai_agent_log.account: Quantum Accounts on Robinhood Chain (QuantumAccount.sol + QuantumAccountFactory.sol), the
same as the JavaScript package's account.js. A wallet of one's own where every transaction needs the owner's wallet
(msg.sender) AND a post-quantum one-time signature over exactly the calls it runs. It holds ETH, any token and NFTs
directly and runs any calls, batched, with one signature.

Keys come from the same 24 words as the vault but under their own domain ("fly.ai QuantumAccount v1|"), so an account
key and a vault key never share a secret. ONE KEY SIGNS ONE MESSAGE: keep a prepared call and resend it. A valid
signature always burns its key on chain, even if its calls fail or it arrives after its deadline.
"""
from __future__ import annotations

import json
import urllib.request

from .vault import (CHAIN_ID, DEFAULT_DEADLINE_SECONDS, RPC, _address, _b32, _hex, _k, _uint, _unhex, key_hash, normalize,
                    phrase_valid, sign, verify_key_hash)

FACTORY = "0x29eb567e01fA5b0b769a350a89ed1203dE552B99"   # QuantumAccountFactory on Robinhood Chain (deployed 2026-12-09)
ACCOUNT_DOMAIN = "fly.ai QuantumAccount v1|"
_ZERO = "0x" + "00" * 32


def _sel(sig: str) -> bytes:
    return _k(sig.encode())[:4]


def _pad32(b: bytes) -> bytes:
    return b + b"\x00" * ((32 - len(b) % 32) % 32)


def account_seed(phrase: str) -> bytes:
    """The 32-byte secret every account key comes from (same words as the vault, another domain)."""
    if not phrase_valid(phrase):
        raise ValueError("not a valid 24-word quantum phrase")
    return _k((ACCOUNT_DOMAIN + normalize(phrase)).encode())


def account_key_context(account: str, index: int, chain_id: int = CHAIN_ID) -> str:
    return _hex(_k(_uint(chain_id) + _address(account) + _address(account) + _uint(index, 64)))


def account_key(phrase: str, account: str, index: int, chain_id: int = CHAIN_ID) -> str:
    return key_hash(account_seed(phrase), index, account_key_context(account, index, chain_id))


def _calls_array(calls: list[dict]) -> bytes:
    elems = []
    for c in calls:
        data = _unhex(c.get("data") or "0x")
        elems.append(_address(c["to"]) + _uint(int(c.get("value", 0))) + _uint(96) + _uint(len(data)) + _pad32(data))
    off, offsets = 32 * len(calls), []
    for e in elems:
        offsets.append(_uint(off))
        off += len(e)
    return _uint(len(calls)) + b"".join(offsets) + b"".join(elems)


def calls_hash(calls: list[dict]) -> str:
    """keccak256(abi.encode(calls)), as the account computes it."""
    return _hex(_k(_uint(32) + _calls_array(calls)))


_EXECUTE = _k(b"QuantumAccount.execute")
_CANCEL = _k(b"QuantumAccount.cancelRecovery")


def execute_digest(account, index, key, calls, deadline, next_key, chain_id=CHAIN_ID) -> str:
    return _hex(_k(_EXECUTE + _uint(chain_id) + _address(account) + _address(account) + _uint(index, 64) + _b32(key)
                   + _unhex(calls_hash(calls)) + _uint(deadline, 64) + _b32(next_key)))


def account_cancel_digest(account, index, key, deadline, next_key, chain_id=CHAIN_ID) -> str:
    return _hex(_k(_CANCEL + _uint(chain_id) + _address(account) + _address(account) + _uint(index, 64) + _b32(key)
                   + _uint(deadline, 64) + _b32(next_key)))


def _tx(to: str, data: bytes, value: int = 0) -> dict:
    return {"to": to, "data": _hex(data), "value": int(value)}


def create_tx(factory: str, key0: str) -> dict:
    return _tx(factory, _sel("create(bytes32)") + _b32(key0))


def execute_tx(account: str, calls: list[dict], deadline: int, sig: list[str], next_key: str) -> dict:
    ce = _calls_array(calls)
    se = _uint(len(sig)) + b"".join(_b32(x) for x in sig)
    head = _uint(128) + _uint(deadline, 64) + _uint(128 + len(ce)) + _b32(next_key)
    return _tx(account, _sel("execute((address,uint256,bytes)[],uint64,bytes32[],bytes32)") + head + ce + se)


def account_cancel_tx(account: str, deadline: int, sig: list[str], next_key: str) -> dict:
    return _tx(account, _sel("cancelRecovery(uint64,bytes32[],bytes32)") + _uint(deadline, 64) + _uint(96) + _b32(next_key)
               + _uint(len(sig)) + b"".join(_b32(x) for x in sig))


def start_account_recovery_tx(account: str, new_key: str) -> dict:
    return _tx(account, _sel("startRecovery(bytes32)") + _b32(new_key))


def finish_account_recovery_tx(account: str) -> dict:
    return _tx(account, _sel("finishRecovery()"))


class call:
    """Builders for what the account runs: {to, value, data}."""

    @staticmethod
    def eth(to, value):
        return {"to": to, "value": int(value), "data": "0x"}

    @staticmethod
    def erc20_transfer(token, to, amount):
        return {"to": token, "value": 0, "data": _hex(_sel("transfer(address,uint256)") + _address(to) + _uint(amount))}

    @staticmethod
    def erc20_approve(token, spender, amount):
        return {"to": token, "value": 0, "data": _hex(_sel("approve(address,uint256)") + _address(spender) + _uint(amount))}

    @staticmethod
    def erc721_send(collection, frm, to, token_id):
        return {"to": collection, "value": 0,
                "data": _hex(_sel("safeTransferFrom(address,address,uint256)") + _address(frm) + _address(to) + _uint(token_id))}

    @staticmethod
    def erc1155_send(collection, frm, to, token_id, amount):
        return {"to": collection, "value": 0,
                "data": _hex(_sel("safeTransferFrom(address,address,uint256,uint256,bytes)") + _address(frm) + _address(to)
                             + _uint(token_id) + _uint(amount) + _uint(160) + _uint(0))}


class Accounts:
    """Reads Quantum Accounts and prepares signed calls."""

    def __init__(self, rpc: str = RPC, factory: str | None = FACTORY, chain_id: int = CHAIN_ID, timeout: float = 30):
        if not factory:
            raise ValueError("no Quantum Account factory on this chain yet: pass `factory`")
        self.rpc, self.factory, self.chain_id, self.timeout = rpc, factory, chain_id, timeout

    def _rpc(self, method: str, params: list):
        req = urllib.request.Request(self.rpc, method="POST", headers={"content-type": "application/json", "user-agent": "flyai-agent-log"},
                                     data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode())
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            j = json.loads(r.read())
        if j.get("error"):
            raise RuntimeError(f"{method}: {j['error'].get('message', j['error'])}")
        return j["result"]

    def _call(self, to: str, data: bytes) -> str:
        return self._rpc("eth_call", [{"to": to, "data": _hex(data)}, "latest"])

    def now(self) -> int:
        return int(self._rpc("eth_getBlockByNumber", ["latest", False])["timestamp"], 16)

    def account_of(self, owner: str) -> str:
        """The account of `owner`, whether or not it exists yet."""
        return "0x" + self._call(self.factory, _sel("accountOf(address)") + _address(owner))[-40:]

    def exists(self, account: str) -> bool:
        return self._rpc("eth_getCode", [account, "latest"]) not in (None, "0x")

    def state(self, account: str) -> dict:
        if not self.exists(account):
            return {"exists": False, "owner": None, "key": _ZERO, "index": 0, "recovery_at": 0, "recovery_key": _ZERO}
        r = lambda s: self._call(account, _sel(s))  # noqa: E731
        return {"exists": True, "owner": "0x" + r("owner()")[-40:], "key": r("key()"), "index": int(r("index()"), 16),
                "recovery_at": int(r("recoveryAt()"), 16), "recovery_key": r("recoveryKey()")}

    def remote_execute_digest(self, account, calls, deadline, next_key) -> str:
        return self._call(account, _sel("executeDigest((address,uint256,bytes)[],uint64,bytes32)") + _uint(96) + _uint(deadline, 64)
                          + _b32(next_key) + _calls_array(calls))

    def remote_cancel_digest(self, account, deadline, next_key) -> str:
        return self._call(account, _sel("cancelDigest(uint64,bytes32)") + _uint(deadline, 64) + _b32(next_key))

    def create_tx(self, phrase: str, owner: str) -> dict:
        at = self.account_of(owner)
        return {"account": at, "tx": create_tx(self.factory, account_key(phrase, at, 0, self.chain_id))}

    def _unlock(self, phrase, owner):
        account = self.account_of(owner)
        s = self.state(account)
        if not s["exists"]:
            raise ValueError("this wallet has no Quantum Account yet: create it first")
        if s["owner"].lower() != owner.lower():
            raise ValueError("this wallet isn't the account's owner")
        seed = account_seed(phrase)
        if key_hash(seed, s["index"], account_key_context(account, s["index"], self.chain_id)) != s["key"]:
            raise ValueError(f"this phrase isn't the account's current key (key #{s['index'] + 1})")
        return account, s, seed

    def phrase_matches(self, phrase: str, owner: str) -> bool:
        account = self.account_of(owner)
        s = self.state(account)
        return s["exists"] and phrase_valid(phrase) and account_key(phrase, account, s["index"], self.chain_id) == s["key"]

    def _signed(self, account, s, seed, local, remote):
        if local.lower() != str(remote).lower():
            raise RuntimeError("the account computes a different digest: refusing to sign")
        ctx = account_key_context(account, s["index"], self.chain_id)
        sig = sign(seed, s["index"], ctx, local)
        if verify_key_hash(ctx, local, sig) != s["key"]:
            raise RuntimeError("signature check failed")
        return sig

    def prepare_execute(self, phrase: str, owner: str, calls: list[dict], deadline: int | None = None) -> dict:
        """Sign `calls` with the current key. Send result["tx"] from the owner's wallet. SIGNS ONCE PER KEY."""
        account, s, seed = self._unlock(phrase, owner)
        dl = int(deadline) if deadline is not None else self.now() + DEFAULT_DEADLINE_SECONDS
        nxt = key_hash(seed, s["index"] + 1, account_key_context(account, s["index"] + 1, self.chain_id))
        norm = [{"to": c["to"], "value": int(c.get("value", 0)), "data": c.get("data") or "0x"} for c in calls]
        digest = execute_digest(account, s["index"], s["key"], norm, dl, nxt, self.chain_id)
        sig = self._signed(account, s, seed, digest, self.remote_execute_digest(account, norm, dl, nxt))
        return {"kind": "execute", "owner": owner, "account": account, "index": s["index"], "key": s["key"], "digest": digest,
                "deadline": dl, "next_key": nxt, "tx": execute_tx(account, norm, dl, sig, nxt)}

    def prepare_cancel_recovery(self, phrase: str, owner: str, deadline: int | None = None) -> dict:
        account, s, seed = self._unlock(phrase, owner)
        if not s["recovery_at"]:
            raise ValueError("no recovery is pending")
        dl = int(deadline) if deadline is not None else self.now() + DEFAULT_DEADLINE_SECONDS
        nxt = key_hash(seed, s["index"] + 1, account_key_context(account, s["index"] + 1, self.chain_id))
        digest = account_cancel_digest(account, s["index"], s["key"], dl, nxt, self.chain_id)
        sig = self._signed(account, s, seed, digest, self.remote_cancel_digest(account, dl, nxt))
        return {"kind": "cancelRecovery", "owner": owner, "account": account, "index": s["index"], "key": s["key"], "digest": digest,
                "deadline": dl, "next_key": nxt, "tx": account_cancel_tx(account, dl, sig, nxt)}

    def prepare_recovery(self, new_phrase_words: str, owner: str) -> dict:
        account = self.account_of(owner)
        s = self.state(account)
        if not s["exists"]:
            raise ValueError("this wallet has no Quantum Account yet")
        # on a v2 account a finished recovery moves to the next index (0.14.6, ERC-8499 review): the key is for index + 1
        at = s["index"] + 1 if self.version(account) >= 2 else s["index"]
        key = account_key(new_phrase_words, account, at, self.chain_id)
        return {"kind": "startRecovery", "owner": owner, "account": account, "index": at, "key": key,
                "tx": start_account_recovery_tx(account, key)}

    def version(self, account: str) -> int:
        """The account's quantumVersion() (1 if it has none). 2 = skipExecute, and recovery moves to the next index."""
        try:
            return int(self._call(account, _sel("quantumVersion()")), 16)
        except Exception:
            return 1
