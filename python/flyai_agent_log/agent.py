"""flyai_agent_log.agent: one object for an AI agent on Robinhood Chain. Its wallet sends its own transactions, its
tokens sit in fly.ai's Quantum Vault (wallet AND post-quantum one-time key to take anything out), and its trades go
into a post-quantum signed daily log (ERC-8547) checked by fly.ai's validators.

    agent = Agent.from_env()                 # FLYAI_AGENT_KEY (+ FLYAI_VAULT_PHRASE, FLYAI_LOG_SEED, FLYAI_AGENT_ID)
    agent.setup_vault()                      # once: makes a 24-word phrase if there is none, registers key #0
    agent.deposit("FLYAI", "250000")         # approves if needed, then deposits
    agent.withdraw("FLYAI", "1000")          # back to the agent's wallet: signs with the next one-time key
    agent.pay("USDG", "5", "0xRecipient")    # straight from the vault to someone else
    agent.status()

Sending from a private key needs `pip install flyai-agent-log[agent]` (eth-account). Or pass `wallet=`: any object
with `.address` and `.send_transaction({"to","data","value"}) -> tx hash`.

ONE KEY SIGNS ONE MESSAGE. Every signed call is written to the journal (state dir, pending.json) BEFORE any node sees
it. If it doesn't get mined, the same call is sent again; a different one is never signed with that key. The journal
is the same file the JavaScript Agent uses.

Amounts are decimal strings in token units ("1.5") or ints in base units.
"""
from __future__ import annotations

import base64
import concurrent.futures
import errno
import math
import secrets
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import SERVER, Client, generate_key, sign_day, trade_line
from .account import Accounts, call as acall, finish_account_recovery_tx
from .vault import (CHAIN_ID, RPC, TOKENS, VAULT, Vault, _k, approve_tx, deposit_eth_tx, deposit_tx, finish_recovery_tx, new_phrase, seed_of,
                    phrase_valid, setup_tx)

_ZERO = "0x" + "00" * 32
_DECIMALS = {TOKENS["ETH"]: 18, TOKENS["FLYAI"].lower(): 18, TOKENS["USDG"].lower(): 6, TOKENS["NVDA"].lower(): 18}


def _is_addr(a) -> bool:
    s = str(a)
    return len(s) == 42 and s.startswith("0x") and all(c in "0123456789abcdefABCDEF" for c in s[2:])


RELAY = "https://api.relay.link"


def _word(v) -> str:
    if isinstance(v, str) and v.startswith("0x") and len(v) == 42:
        return v[2:].lower().rjust(64, "0")
    return format(int(v), "x").rjust(64, "0")


def _abi_string(r) -> str:
    h = str(r or "0x")[2:]
    if len(h) == 64:
        return bytes.fromhex(h).replace(b"\x00", b"").decode("utf-8", "replace")
    if len(h) < 128:
        return ""
    off = int(h[:64], 16) * 2
    n = int(h[off:off + 64], 16)
    return bytes.fromhex(h[off + 64:off + 64 + n * 2]).decode("utf-8", "replace")


def checksum(a: str) -> str:
    s = str(a).lower().removeprefix("0x")
    h = _k(s.encode()).hex()
    return "0x" + "".join(c.upper() if int(h[i], 16) >= 8 else c for i, c in enumerate(s))


def _plain(v):
    if isinstance(v, dict):
        return {k: _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    if isinstance(v, int) and not isinstance(v, bool) and abs(v) > 2**53:
        return str(v)          # token amounts: too big for a JSON number in JavaScript
    return v


# ---- the signing record, sealed under the 24 words (same format as the JavaScript package) ----

_RECORD_TAG = b"fly.ai QuantumVault journal v1|"


def record_key(phrase: str) -> bytes:
    """The AES-256 key that seals a vault's signing record: keccak256("fly.ai QuantumVault journal v1|" || seed)."""
    return _k(_RECORD_TAG + seed_of(phrase))


def seal_record(record: dict, phrase: str) -> str:
    """"fqj1." + base64url(iv(12) || AES-256-GCM ciphertext || tag(16))."""
    from Crypto.Cipher import AES
    iv = os.urandom(12)
    ct, tag = AES.new(record_key(phrase), AES.MODE_GCM, nonce=iv).encrypt_and_digest(json.dumps(record, separators=(",", ":")).encode())
    return "fqj1." + base64.urlsafe_b64encode(iv + ct + tag).decode().rstrip("=")


def open_record(blob: str, phrase: str) -> dict:
    from Crypto.Cipher import AES
    if not str(blob).startswith("fqj1."):
        raise ValueError("not a vault signing record (fqj1.…)")
    t = str(blob)[5:].strip()
    raw = base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))
    try:
        return json.loads(AES.new(record_key(phrase), AES.MODE_GCM, nonce=raw[:12]).decrypt_and_verify(raw[12:-16], raw[-16:]))
    except ValueError:
        raise ValueError("this record wasn't sealed with these 24 words") from None


# FreshnessRegistry on Robinhood Chain (reserve-then-sign; deployed 2026-12-09, proxy behind the 30-day timelock, Sourcify exact)
FRESHNESS_REGISTRY = "0xd9f75599CAaE8eD8F7dAd216CB989C35F64c00F8"
_FRESHNESS_REGISTRY_BLOCK = 134_129_249   # its first block on Robinhood Chain
# Reserved(address indexed owner, address indexed target, uint64 indexed index, bytes32 key, bytes32 digest, uint64 deadline)
_RESERVED_TOPIC = "0x08a7a7f78ec72220ff133105e49a491db8ee8b7bf21daf00e1ff545d6ff0663a"
_RESERVE_SEL = "090d7d19"        # reserve(address,uint64,bytes32,bytes32,uint64): target, index, key, digest, deadline
_RESERVATION_SEL = "e460194d"    # reservation(address,address,uint64,bytes32): owner, target, index, key


class NoRecordError(RuntimeError):
    """This device can't prove the vault's current one-time key is unused."""

    def __init__(self, index: int):
        super().__init__(f"this device has no record of one-time key #{index + 1}: another device with the same 24 words may already "
                         "have signed with it. A restored record (restore_record / import_record) lets this device send a signed "
                         "call it holds again, but never sign a new one: a backup can't prove it is the latest. Send the waiting "
                         "call, or start a recovery. Only if you are sure no other device signed anything that wasn't mined, call "
                         "trust_current_key().")
        self.code, self.index = "no-record", index


def record_backup_message(owner: str, blob: str, ts: int) -> str:
    """The message the owner's wallet signs to store a sealed record on fly.ai's server."""
    return f"fly.ai vault record\n{owner.lower()}\n0x{_k(blob.encode()).hex()}\n{ts}"


def flyai_backup(server: str = SERVER):
    """Keep the sealed signing record on fly.ai's mine server (sealed before it leaves; only the owner's wallet can replace it)."""
    def url(owner):
        return f"{server}/api/vault/record/{owner.lower()}"

    class _FlyaiBackup:
        def save(self, blob: str, ctx: dict):
            if not ctx.get("sign"):
                raise RuntimeError("the wallet can't sign messages, so it can't back up to fly.ai")
            ts = int(time.time())
            body = json.dumps({"blob": blob, "ts": ts, "signature": ctx["sign"](record_backup_message(ctx["owner"], blob, ts))}).encode()
            req = urllib.request.Request(url(ctx["owner"]), data=body, method="POST",
                                         headers={"content-type": "application/json", "user-agent": "flyai-agent-log"})
            try:
                urllib.request.urlopen(req, timeout=30).read()
            except urllib.error.HTTPError as e:
                raise RuntimeError(f"fly.ai backup: {e.code}") from None

        def load(self, ctx: dict):
            req = urllib.request.Request(url(ctx["owner"]), headers={"user-agent": "flyai-agent-log"})
            try:
                return json.loads(urllib.request.urlopen(req, timeout=30).read()).get("blob")
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return None
                raise RuntimeError(f"fly.ai backup: {e.code}") from None
    return _FlyaiBackup()


def simple_backup(box: dict | None = None):
    """A backup kept in a dict (tests, or your own storage)."""
    box = {} if box is None else box

    class _Simple:
        def save(self, blob, ctx):
            box[ctx["owner"].lower()] = blob

        def load(self, ctx):
            return box.get(ctx["owner"].lower())
    b = _Simple()
    b.box = box
    return b


class KeyWallet:
    """A wallet from a private key: sends EIP-1559 transactions on its own (needs eth-account)."""

    def __init__(self, private_key: str, rpc: str = RPC, chain_id: int = CHAIN_ID):
        try:
            from eth_account import Account
        except ImportError as e:
            raise ImportError("sending from a private key needs: pip install flyai-agent-log[agent]") from e
        self._acct = Account.from_key(private_key)
        self.address = self._acct.address
        self._v = Vault(rpc=rpc, chain_id=chain_id)
        self.chain_id = chain_id

    def sign_message(self, text: str) -> str:
        """EIP-191 personal_sign: 65 bytes r || s || v (v = 27 or 28)."""
        from eth_account.messages import encode_defunct
        return "0x" + bytes(self._acct.sign_message(encode_defunct(text=text)).signature).hex()

    def sign_transaction(self, t: dict) -> str:
        signed = self._acct.sign_transaction({"type": 2, "chainId": t["chainId"], "nonce": t["nonce"],
                                              "maxPriorityFeePerGas": t["maxPriorityFeePerGas"], "maxFeePerGas": t["maxFeePerGas"],
                                              "gas": t["gas"], "to": checksum(t["to"]), "value": t.get("value", 0),
                                              "data": t.get("data", "0x"), "accessList": []})
        raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
        return "0x" + bytes(raw).hex()

    def send_transaction(self, tx: dict) -> str:
        r = self._v._rpc
        nonce = int(r("eth_getTransactionCount", [self.address, "pending"]), 16)
        price = int(r("eth_gasPrice", []), 16)
        try:
            tip = int(r("eth_maxPriorityFeePerGas", []), 16)
        except Exception:
            tip = 0
        value = int(tx.get("value", 0))
        est = int(r("eth_estimateGas", [{"from": self.address, "to": tx["to"], "data": tx.get("data", "0x"), "value": hex(value)}]), 16)
        raw = self.sign_transaction({"chainId": self.chain_id, "nonce": nonce, "maxPriorityFeePerGas": tip,
                                     "maxFeePerGas": price * 2 + tip, "gas": est * 13 // 10, "to": tx["to"], "value": value,
                                     "data": tx.get("data", "0x")})
        return r("eth_sendRawTransaction", [raw])


_EXECUTION_FAILED = "0x" + _k(b"ExecutionFailed(uint64,bytes32,bytes)").hex()
_SIGNED_TOO_LATE = "0x" + _k(b"SignedTooLate(uint64,uint64)").hex()


def _revert_text(data: str) -> str:
    """The reason inside ExecutionFailed(index, callsHash, bytes reason): which call, and its Error(string) if any."""
    try:
        h = str(data)[2:]
        off = int(h[64:128], 16) * 2
        n = int(h[off:off + 64], 16)
        r = h[off + 64:off + 64 + n * 2]
        i = int(r[8:72], 16) if len(r) >= 72 else None
        p = r.find("08c379a0")
        if p >= 0:
            t = r[p + 8:]
            ln = int(t[64:128], 16)
            return f"call {i}: " + bytes.fromhex(t[128:128 + ln * 2]).decode("utf-8", "replace")
        return f"call {i} reverted"
    except Exception:
        return "reverted"


class _AccountBackend:
    """A Quantum Account behind the interface the Agent uses for the vault (account mode)."""

    def __init__(self, accounts: Accounts, owner: str, rpc_call):
        self.accounts, self.owner, self._call_rpc, self.chain_id, self._at, self.kind = accounts, owner, rpc_call, accounts.chain_id, None, "account"

    @property
    def vault(self) -> str:
        if not self._at:
            self._at = checksum(self.accounts.account_of(self.owner))
        return self._at

    def _rpc(self, method: str, params: list):
        return self._call_rpc(method, params)

    def account(self, _owner=None) -> dict:
        return self.accounts.state(self.vault)

    def now(self) -> int:
        return self.accounts.now()

    def balances(self, _owner, tokens=None) -> dict:
        tokens = list(TOKENS.values()) if tokens is None else tokens
        out = {}
        for t in tokens:
            if t == TOKENS["ETH"]:
                out[t] = int(self._call_rpc("eth_getBalance", [self.vault, "latest"]), 16)
            else:
                r = self._call_rpc("eth_call", [{"to": t, "data": "0x70a08231" + self.vault[2:].lower().rjust(64, "0")}, "latest"])
                out[t] = int(r if r not in (None, "0x") else "0x0", 16)
        return out

    def min_flyai_for_others(self) -> int:
        return 0

    def phrase_matches(self, phrase, owner) -> bool:
        return self.accounts.phrase_matches(phrase, owner)

    def prepare_cancel_recovery(self, phrase, owner):
        return self.accounts.prepare_cancel_recovery(phrase, owner)

    def prepare_recovery(self, new_phrase_words, owner):
        return self.accounts.prepare_recovery(new_phrase_words, owner)


class Agent:
    def __init__(self, private_key: str | None = None, wallet=None, phrase: str | None = None, log_seed: str | None = None,
                 agent_id: int | None = None, state_dir: str = ".flyai-agent", rpc: str = RPC, vault: str = VAULT,
                 chain_id: int = CHAIN_ID, server: str = SERVER, relay: str = RELAY, backup=None, account=None, freshness=None):
        self.wallet = wallet or (KeyWallet(private_key, rpc, chain_id) if private_key else None)
        if not self.wallet or not getattr(self.wallet, "address", None) or not hasattr(self.wallet, "send_transaction"):
            raise ValueError("give private_key, or a wallet with address and send_transaction")
        self.address = checksum(self.wallet.address)
        self._opts = dict(rpc=rpc, vault=vault, chain_id=chain_id, server=server, relay=relay, state_dir=state_dir)
        self._rpc_plain = Vault(rpc=rpc, vault=vault, chain_id=chain_id)._rpc
        # account mode (account={"factory": ...}): the agent's assets live in its own Quantum Account, not the shared vault
        self.mode = "account" if account else "vault"
        if account:
            factory = account.get("factory") if isinstance(account, dict) else account
            self.accounts = Accounts(rpc=rpc, factory=factory, chain_id=chain_id)
            self.vault = _AccountBackend(self.accounts, self.address, self._rpc_plain)
        else:
            self.vault = Vault(rpc=rpc, vault=vault, chain_id=chain_id)
        self.state_dir = Path(state_dir)
        # reserve-then-sign (0.12.0, optional): freshness from the chain instead of this device's own memory
        self.freshness = None
        if freshness or isinstance(freshness, dict):   # an empty dict switches it on with the defaults, as {} does in JS (0.14.2)
            reg = freshness if isinstance(freshness, str) else ((freshness.get("registry") if isinstance(freshness, dict) else None) or FRESHNESS_REGISTRY)
            if not reg:
                raise ValueError("freshness: no FreshnessRegistry on this chain yet: pass {'registry': ...}")
            o = freshness if isinstance(freshness, dict) else {}
            # finality (0.13.0): "receipt" = N blocks on top (trusts the sequencer), "safe" = its batch is on the parent
            # chain, "finalized" = that parent block is final
            c, t, p = o.get("confirmations", 2), o.get("timeout"), o.get("poll", 3)
            # 0.14.0 (phase 4 review): settings checked, not coerced
            if isinstance(c, bool) or not isinstance(c, int) or c < 0 or c > 2**53 - 1:   # JS's Number.MAX_SAFE_INTEGER, as in JS
                raise ValueError("freshness confirmations is a whole number, 0 or more")
            if isinstance(p, bool) or not isinstance(p, (int, float)) or not math.isfinite(p) or p <= 0:
                raise ValueError("freshness poll is a number of seconds above 0")
            if t is not None and (isinstance(t, bool) or not isinstance(t, (int, float)) or not math.isfinite(t) or t <= 0):
                raise ValueError("freshness timeout is a number of seconds above 0 (or leave it out)")
            # where to start reading the registry's Reserved events (0.14.3): its first block, known for the default registry
            fb = o.get("from_block", _FRESHNESS_REGISTRY_BLOCK if str(reg).lower() == FRESHNESS_REGISTRY.lower() else 0)
            if isinstance(fb, bool) or not isinstance(fb, int) or fb < 0 or fb > 2**53 - 1:
                raise ValueError("freshness from_block is a block number, 0 or more")
            self.freshness = {"registry": reg, "confirmations": c, "finality": o.get("finality", "receipt"), "timeout": t, "poll": float(p), "from_block": fb}
            if self.freshness["finality"] not in ("receipt", "safe", "finalized"):
                raise ValueError('freshness finality is "receipt", "safe" or "finalized"')
        self.backup = backup
        self.agent_id = None if agent_id in (None, "") else int(agent_id)
        self._phrase = phrase
        self._log_seed = log_seed
        self.client = Client(server)
        self.relay = relay

    @classmethod
    def from_env(cls, env=None, **extra) -> "Agent":
        """FLYAI_AGENT_KEY, FLYAI_VAULT_PHRASE, FLYAI_LOG_SEED, FLYAI_AGENT_ID, FLYAI_STATE_DIR, FLYAI_RPC, FLYAI_RECORD_BACKUP=flyai."""
        env = os.environ if env is None else env
        if not env.get("FLYAI_AGENT_KEY") and "wallet" not in extra and "private_key" not in extra:
            raise ValueError("set FLYAI_AGENT_KEY to the agent wallet's private key")
        from .account import FACTORY as _F
        if (env.get("FLYAI_ACCOUNT_FACTORY") or (env.get("FLYAI_ACCOUNT") == "1" and _F)) and "account" not in extra:
            extra["account"] = {"factory": env.get("FLYAI_ACCOUNT_FACTORY") or _F}
        if env.get("FLYAI_RECORD_BACKUP") == "flyai" and "backup" not in extra:
            extra["backup"] = flyai_backup()
        kw = dict(private_key=env.get("FLYAI_AGENT_KEY"), phrase=env.get("FLYAI_VAULT_PHRASE"), log_seed=env.get("FLYAI_LOG_SEED"),
                  agent_id=env.get("FLYAI_AGENT_ID"), state_dir=env.get("FLYAI_STATE_DIR", ".flyai-agent"), rpc=env.get("FLYAI_RPC", RPC))
        kw.update(extra)
        return cls(**kw)

    # ---- files ----
    def _file(self, name: str) -> Path:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        return self.state_dir / name

    def _read(self, name: str, fallback):
        f = self._file(name)
        return json.loads(f.read_text("utf-8")) if f.exists() else fallback

    def _write_text(self, name: str, text: str):
        """Atomic and on disk before it returns (0.13.0): a temporary file in the same folder, flushed (fsync), renamed
        over the old one, then the folder flushed where the system allows it. A crash leaves the old file or the new one,
        never half of either. Local storage: it can't tell a restored older copy of the folder from the latest one."""
        # 0.14.0 (phase 4 review): a temp name of its own, created exclusively, every byte written (a short write is
        # continued), and only "this system can't flush a folder" is ignored
        f = self._file(name)
        tmp = f.with_name(f"{f.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp")
        data = text.encode("utf-8")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            try:
                view = memoryview(data)
                while view:
                    n = os.write(fd, view)
                    if n <= 0:
                        raise OSError(f"couldn't write {f}")
                    view = view[n:]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, f)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        try:
            dfd = os.open(f.parent, os.O_RDONLY)
        except (PermissionError, IsADirectoryError):
            return                                     # Windows can't open a folder to flush it
        try:
            os.fsync(dfd)
        except OSError as e:
            if e.errno not in (errno.EINVAL, errno.EBADF, errno.ENOTSUP, errno.EACCES, errno.EPERM):
                raise
        finally:
            os.close(dfd)

    def _write(self, name: str, v):
        self._write_text(name, json.dumps(v, indent=2) + "\n")

    def _phrase_or_none(self):
        if self._phrase:
            return self._phrase
        f = self._file("vault-phrase.txt")
        if not f.exists():
            return None
        p = f.read_text("utf-8").strip()
        if not phrase_valid(p):
            raise ValueError(f"{f} isn't a valid 24-word phrase")
        self._phrase = p
        return p

    def _need_phrase(self) -> str:
        p = self._phrase_or_none()
        if not p:
            raise ValueError("no quantum phrase: run setup_vault() first, or set FLYAI_VAULT_PHRASE")
        return p

    # ---- tokens and amounts ----
    def token(self, t) -> str:
        a = TOKENS.get(str(t).upper(), t)
        if not _is_addr(a):
            raise ValueError(f"unknown token {t}: use FLYAI, ETH, USDG, NVDA or an address")
        return a

    def decimals(self, token: str) -> int:
        d = _DECIMALS.get(token.lower())
        if d is not None:
            return d
        return int(self.vault._rpc("eth_call", [{"to": token, "data": "0x313ce567"}, "latest"]), 16)

    def units(self, token: str, amount) -> int:
        if isinstance(amount, int) and not isinstance(amount, bool):
            return amount
        d = self.decimals(token)
        w, _, f = str(amount).replace(",", "").replace("_", "").partition(".")
        if not (w + f) or not (w or "0").isdigit() or not (f or "0").isdigit() or len(f) > d:
            raise ValueError(f"not an amount: {amount}")
        n = int(w or "0") * 10 ** d + int((f + "0" * d)[:d] or "0")
        if n == 0:
            raise ValueError("amount is zero")
        return n

    def format(self, token: str, n: int) -> str:
        d = self.decimals(token)
        s = str(n).rjust(d + 1, "0")
        f = s[len(s) - d:].rstrip("0")
        return s[:len(s) - d] + ("." + f if f else "")

    # ---- sending ----
    def send(self, tx: dict, wait: bool = True, timeout: float = 120) -> dict:
        h = self.wallet.send_transaction({"to": tx["to"], "data": tx["data"], "value": int(tx.get("value", 0))})
        if not wait:
            return {"hash": h}
        end = time.time() + timeout
        while time.time() < end:
            r = self.vault._rpc("eth_getTransactionReceipt", [h])
            if r:
                if r["status"] != "0x1":
                    raise RuntimeError(f"transaction {h} reverted")
                return {"hash": h, "block": int(r["blockNumber"], 16)}
            time.sleep(1)
        raise TimeoutError(f"transaction {h} not mined after {timeout:.0f}s")

    def eth_balance(self) -> int:
        return int(self.vault._rpc("eth_getBalance", [self.address, "latest"]), 16)

    # ---- the wallet itself: balances, sending tokens and NFTs, swapping ----
    def _eth_call(self, to: str, data: str) -> str:
        r = self.vault._rpc("eth_call", [{"to": to, "data": data}, "latest"])
        return "0x0" if r in (None, "0x") else r

    def balance_of(self, token, who: str | None = None) -> int:
        """Balance of `token` in a wallet (default: the agent's), in base units. ETH is "ETH" or address 0."""
        t, who = self.token(token), who or self.address
        if t == TOKENS["ETH"]:
            return int(self.vault._rpc("eth_getBalance", [who, "latest"]), 16)
        return int(self._eth_call(t, "0x70a08231" + _word(who)), 16)

    def token_info(self, token) -> dict:
        """{address, name, symbol, decimals} of an ERC-20 (or ETH)."""
        t = self.token(token)
        if t == TOKENS["ETH"]:
            return {"address": t, "name": "Ether", "symbol": "ETH", "decimals": 18}
        def text(sel):
            try:
                return _abi_string(self.vault._rpc("eth_call", [{"to": t, "data": sel}, "latest"]))
            except Exception:
                return ""
        name, symbol = text("0x06fdde03"), text("0x95d89b41")
        try:
            decimals = self.decimals(t)
        except Exception:
            decimals = None
        if decimals is None or (not name and not symbol):
            raise ValueError(f"{t} doesn't look like an ERC-20 token")
        return {"address": checksum(t), "name": name, "symbol": symbol, "decimals": decimals}

    def transfer(self, token, amount, to: str) -> dict:
        """Send ETH or an ERC-20 from the agent's wallet (not the vault)."""
        if not _is_addr(to):
            raise ValueError(f"not an address: {to}")
        t = self.token(token)
        n = self.units(t, amount)
        have = self.balance_of(t)
        if have < n:
            raise ValueError(f"the wallet holds {self.format(t, have)}, less than {self.format(t, n)}")
        tx = {"to": to, "data": "0x", "value": n} if t == TOKENS["ETH"] else {"to": t, "data": "0xa9059cbb" + _word(to) + _word(n), "value": 0}
        return {**self.send(tx), "token": t, "amount": n, "to": to}

    def is_erc1155(self, collection: str) -> bool:
        try:
            return int(self._eth_call(collection, "0x01ffc9a7" + "d9b67a26".ljust(64, "0")), 16) == 1
        except Exception:
            return False

    def send_nft(self, collection: str, token_id, to: str, amount: int = 1) -> dict:
        """Send an NFT from the agent's wallet: ERC-721, or `amount` of an ERC-1155 id (safe transfer functions)."""
        if not _is_addr(collection) or not _is_addr(to):
            raise ValueError("collection and to are addresses")
        i, n = int(token_id), int(amount)
        if self.mode == "account":                       # from the account, signed with a one-time key
            frm = self.vault.vault
            if self.is_erc1155(collection):
                have = int(self._eth_call(collection, "0x00fdd58e" + _word(frm) + _word(i)), 16)
                if have < n:
                    raise ValueError(f"the account holds {have} of id {i}")
                return {**self.execute([acall.erc1155_send(collection, frm, to, i, n)], label="nft"), "standard": "ERC-1155", "collection": collection, "id": i, "amount": n, "to": to}
            if ("0x" + self._eth_call(collection, "0x6352211e" + _word(i))[-40:]).lower() != frm.lower():
                raise ValueError(f"the account doesn't own #{i} of {collection}")
            return {**self.execute([acall.erc721_send(collection, frm, to, i)], label="nft"), "standard": "ERC-721", "collection": collection, "id": i, "to": to}
        if self.is_erc1155(collection):
            have = int(self._eth_call(collection, "0x00fdd58e" + _word(self.address) + _word(i)), 16)
            if have < n:
                raise ValueError(f"the wallet holds {have} of id {i}")
            data = "0xf242432a" + _word(self.address) + _word(to) + _word(i) + _word(n) + _word(0xa0) + _word(0)
            return {**self.send({"to": collection, "data": data, "value": 0}), "standard": "ERC-1155", "collection": collection, "id": i, "amount": n, "to": to}
        owner = "0x" + self._eth_call(collection, "0x6352211e" + _word(i))[-40:]
        if owner.lower() != self.address.lower():
            raise ValueError(f"the wallet doesn't own #{i} of {collection}")
        data = "0x42842e0e" + _word(self.address) + _word(to) + _word(i)
        return {**self.send({"to": collection, "data": data, "value": 0}), "standard": "ERC-721", "collection": collection, "id": i, "to": to}

    def _relay(self, path: str, body=None):
        req = urllib.request.Request(self.relay + path, method="GET" if body is None else "POST",
                                     headers={"content-type": "application/json", "user-agent": "flyai-agent-log"},
                                     data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read()).get("message")
            except Exception:
                msg = None
            raise RuntimeError(f"no swap route: {msg or e.code}") from None

    def quote_swap(self, frm, to, amount, app_fee: dict | None = None) -> dict:
        """A swap quote on Robinhood Chain through Relay (https://relay.link). Nothing is sent. app_fee: {recipient, bps}."""
        tin, tout = self.token(frm), self.token(to)
        n = self.units(tin, amount)
        who = self.vault.vault if self.mode == "account" else self.address
        body = {"user": who, "recipient": who, "originChainId": self.vault.chain_id, "destinationChainId": self.vault.chain_id,
                "originCurrency": tin, "destinationCurrency": tout, "amount": str(n), "tradeType": "EXACT_INPUT"}
        if app_fee:
            body["appFees"] = [{"recipient": app_fee["recipient"], "fee": str(app_fee["bps"])}]
        q = self._relay("/quote", body)
        if not q.get("steps"):
            raise RuntimeError(f"no swap route: {q.get('message')}")
        out = (q.get("details") or {}).get("currencyOut") or {}
        return {"from": tin, "to": tout, "amount_in": n, "amount_out": int(out.get("amount") or 0), "amount_out_text": out.get("amountFormatted"),
                "quote": q, "at": time.time(), "app_fee": app_fee}

    def _check_relay(self, q: dict) -> list[dict]:
        chains = self._relay("/chains").get("chains") or []
        c = next((x for x in chains if int(x.get("id", 0)) == self.vault.chain_id), None)
        if not c:
            raise RuntimeError("Relay doesn't list this chain")
        k = c.get("contracts") or {}
        calls = {a.lower() for a in [k.get("approvalProxy"), k.get("erc20Router"), k.get("relayReceiver"), *(k.get("v3") or {}).values(),
                                     *[(v or {}).get("depository") for v in (c.get("protocol") or {}).values()]] if a}
        solvers = {a.lower() for a in c.get("solverAddresses") or []}
        native_in, txs = q["from"] == TOKENS["ETH"], []
        for step in q["quote"]["steps"]:
            if step.get("kind") != "transaction":
                raise RuntimeError(f"unexpected swap step: {step.get('kind')}")
            for it in step.get("items") or []:
                d = it.get("data") or {}
                to, data, value = str(d.get("to") or "").lower(), str(d.get("data") or "0x"), int(d.get("value") or 0)
                if int(d.get("chainId") or self.vault.chain_id) != self.vault.chain_id:
                    raise RuntimeError("the swap has a transaction on another chain")
                if value > (q["amount_in"] if native_in else 0):
                    raise RuntimeError("the swap would send more ETH than you pay")
                if data[:10].lower() == "0x095ea7b3":
                    spender, allowance = "0x" + data[34:74].lower(), int(data[74:138], 16)
                    if to != q["from"].lower() or spender not in calls or allowance > q["amount_in"]:
                        raise RuntimeError("the swap asks for an unexpected approve")
                elif to not in calls and not (to in solvers and data == "0x" and native_in):
                    raise RuntimeError(f"the swap calls {to}, not one of Relay's contracts")
                txs.append({"to": d["to"], "data": data, "value": value})
        if not txs:
            raise RuntimeError("the swap has no transactions")
        return txs

    def swap(self, frm, to, amount, quoted: dict | None = None, max_drop: float = 0.01, app_fee: dict | None = None) -> dict:
        """Swap through Relay. Every transaction in the quote is checked (only Relay's contracts, only the input token
        approved). A `quoted` quote older than 10 seconds is fetched again; refused if it now gives more than `max_drop` less."""
        q = quoted or self.quote_swap(frm, to, amount, app_fee)
        if quoted and time.time() - q.get("at", 0) > 10:
            fresh = self.quote_swap(q["from"], q["to"], q["amount_in"], q.get("app_fee") or app_fee)
            if fresh["amount_out"] < q["amount_out"] * (1 - max_drop):
                raise RuntimeError(f"the price moved: you'd now get {fresh['amount_out_text']} instead of {q['amount_out_text']}. Get a new quote")
            q = fresh
        txs = self._check_relay(q)
        if self.mode == "account":                       # the whole route in one signed execute
            r = self.execute([{"to": t["to"], "value": t["value"], "data": t["data"]} for t in txs], label="swap")
            return {"hashes": [r["hash"]], "key_index": r["key_index"], "from": q["from"], "to": q["to"], "amount_in": q["amount_in"],
                    "amount_out": q["amount_out"], "amount_out_text": q["amount_out_text"]}
        hashes = []
        for tx in txs:
            try:
                hashes.append(self.send(tx)["hash"])
            except RuntimeError as e:
                if "revert" not in str(e):
                    raise
                raise RuntimeError("the swap would fail on chain right now (the price moved, or the route expired): get a new quote"
                                   + (" (the approve went through)" if hashes else "")) from None
        return {"hashes": hashes, "from": q["from"], "to": q["to"], "amount_in": q["amount_in"], "amount_out": q["amount_out"], "amount_out_text": q["amount_out_text"]}

    # ---- vault ----
    def setup_vault(self) -> dict:
        """Set the vault (or, in account mode, the Quantum Account) up once. Makes a 24-word phrase if there is none."""
        if self.mode == "account":
            return self._setup_account()
        a = self.vault.account(self.address)
        phrase, made = self._phrase_or_none(), False
        if a["key"] != _ZERO:
            if not phrase:
                raise ValueError("this wallet's vault is set up, but no phrase is here: set FLYAI_VAULT_PHRASE or put it in vault-phrase.txt")
            if not self.vault.phrase_matches(phrase, self.address):
                raise ValueError("this phrase isn't the one behind this vault")
            return {"already": True, "address": self.address}
        if not phrase:
            phrase, made = new_phrase(), True
            self._write_text("vault-phrase.txt", phrase + "\n")
            self._phrase = phrase
        r = self.send(setup_tx(phrase, self.address, self.vault.vault, self.vault.chain_id))
        self._set_fresh(0)                         # this device registered key #1: nobody has signed with it
        self._save_backup(False)
        out = {**r, "address": self.address, "phrase_file": str(self._file("vault-phrase.txt")) if made else None}
        if made:
            out["note"] = "24 new words saved: back them up offline. With this wallet they are the only way to take tokens out."
        return out

    def _setup_account(self) -> dict:
        at = self.vault.vault
        st = self.accounts.state(at)
        phrase, made = self._phrase_or_none(), False
        if st["exists"]:
            if st["owner"].lower() != self.address.lower():
                raise ValueError("this account belongs to another wallet")
            if not phrase:
                raise ValueError("this wallet's Quantum Account exists, but no phrase is here: set FLYAI_VAULT_PHRASE or put it in vault-phrase.txt")
            if not self.accounts.phrase_matches(phrase, self.address):
                raise ValueError("this phrase isn't the one behind this account")
            return {"already": True, "address": self.address, "account": at}
        if not phrase:
            phrase, made = new_phrase(), True
            self._write_text("vault-phrase.txt", phrase + "\n")
            self._phrase = phrase
        r = self.send(self.accounts.create_tx(phrase, self.address)["tx"])
        self._set_fresh(0)
        self._save_backup(False)
        return {**r, "address": self.address, "account": at, "phrase_file": str(self._file("vault-phrase.txt")) if made else None}

    def execute(self, calls: list[dict], label: str | None = None) -> dict:
        """Account mode: run any calls from the account, signed with the next one-time key. calls: [{to, value, data}]"""
        if self.mode != "account":
            raise ValueError("execute is for account mode (give account={'factory': ...})")
        norm = [{"to": checksum(c["to"]), "value": int(c.get("value", 0)), "data": str(c.get("data") or "0x").lower()} for c in calls]
        ask = {"label": label, "calls": [{"to": c["to"].lower(), "value": str(c["value"]), "data": c["data"]} for c in norm]}
        phrase = self._need_phrase()
        r = self._one_time("execute", ask, lambda: self.accounts.prepare_execute(phrase, self.address, norm))
        # the account burns the key even when the calls fail (see QuantumAccount.sol): read what it says happened
        rc = self._rpc_plain("eth_getTransactionReceipt", [r["hash"]]) or {}
        logs = [lg for lg in rc.get("logs") or [] if lg["address"].lower() == self.vault.vault.lower()]
        failed = next((lg for lg in logs if lg["topics"][0] == _EXECUTION_FAILED), None)
        if failed:
            e = RuntimeError(f"the calls didn't run (one-time key #{r['key_index'] + 1} was used; sign again with the next one): {_revert_text(failed['data'])}")
            e.code, e.hash = "calls-failed", r["hash"]
            raise e
        if any(lg["topics"][0] == _SIGNED_TOO_LATE for lg in logs):
            e = RuntimeError(f"it arrived after its deadline, so nothing ran (one-time key #{r['key_index'] + 1} was used)")
            e.code, e.hash = "too-late", r["hash"]
            raise e
        return r

    def move_from_vault(self, token, amount=None) -> dict:
        """Account mode: send what the shared vault holds into the account (one vault withdrawal to the account's address)."""
        o = self._opts
        legacy = Agent(wallet=self.wallet, phrase=self._need_phrase(), backup=self.backup, state_dir=o["state_dir"], rpc=o["rpc"],
                       vault=o["vault"], chain_id=o["chain_id"], server=o["server"], relay=o["relay"])
        return legacy.withdraw(token, amount, self.vault.vault)

    def deposit(self, token, amount) -> dict:
        """Deposit `amount` of `token` (approves first when needed). Tokens other than FLYAI need 200,000 FLYAI in the vault.
        In account mode: send it from the wallet into the account."""
        if self.mode == "account":
            return self.transfer(token, amount, self.vault.vault)
        t = self.token(token)
        n = self.units(t, amount)
        if self.vault.account(self.address)["key"] == _ZERO:
            raise ValueError("no vault yet: run setup_vault() first")
        if t.lower() != TOKENS["FLYAI"].lower():
            need = self.vault.min_flyai_for_others()
            have = self.vault.balances(self.address, [TOKENS["FLYAI"]])[TOKENS["FLYAI"]]
            if have < need:
                raise ValueError(f"deposit {self.format(TOKENS['FLYAI'], need)} FLYAI first: other tokens (ETH included) need it in the vault")
        if t == TOKENS["ETH"]:
            return {**self.send(deposit_eth_tx(n, self.vault.vault)), "token": t, "amount": n}
        data = "0xdd62ed3e" + self.address[2:].lower().rjust(64, "0") + self.vault.vault[2:].lower().rjust(64, "0")
        allowance = int(self.vault._rpc("eth_call", [{"to": t, "data": data}, "latest"]), 16)
        approve = self.send(approve_tx(t, n, self.vault.vault))["hash"] if allowance < n else None
        return {**self.send(deposit_tx(t, n, self.vault.vault)), "approve": approve, "token": t, "amount": n}

    def _slot(self, index: int) -> str:
        return f"{self.vault.vault.lower()}:{self.address.lower()}:{index}"

    # ---- the signing record: what this device knows about the current one-time key ----
    def _record_id(self) -> str:
        return f"{self.vault.vault.lower()}:{self.address.lower()}"

    def _fresh(self):
        return (self._read("record.json", {}).get(self._record_id()) or {}).get("fresh")

    def _set_fresh(self, index: int):
        r = self._read("record.json", {})
        r[self._record_id()] = {**(r.get(self._record_id()) or {}), "fresh": int(index), "at": datetime.now(timezone.utc).isoformat()}
        self._write("record.json", r)

    def _knows_unused(self, index: int, journal: dict) -> bool:
        if self._fresh() == int(index):
            return True
        # fail closed (0.11.0): "i is unused" is only this device's own knowledge; an entry a backup brought in doesn't count
        prev = journal.get(self._slot(int(index) - 1))
        return bool(prev and not prev.get("imported") and (prev.get("done") or prev.get("sent")) and int(index) > 0)

    def export_record(self) -> str:
        """What this device holds for this owner wallet (the vault's key chain and the account's), sealed with the 24 words."""
        owner, journal, fresh_all = self.address.lower(), self._read("pending.json", {}), self._read("record.json", {})
        ids = {":".join(k.split(":")[:2]) for k in journal} | set(fresh_all)
        ids = {i for i in ids if i.split(":")[1] == owner}
        entries, fresh = {}, {}
        for rid in ids:
            # the newest two keys of each chain (the current one, and the one before it that shows ours moved it on)
            mine = sorted(((k, v) for k, v in journal.items() if k.startswith(rid + ":")), key=lambda kv: -int(kv[0].split(":")[-1]))
            entries.update(dict(mine[:2]))
            if (fresh_all.get(rid) or {}).get("fresh") is not None:
                fresh[rid] = fresh_all[rid]["fresh"]
        # "fresh" stays in the format for older readers but is no longer filled: another device must not take it as proof
        del fresh
        return seal_record({"v": 2, "owner": owner, "fresh": {}, "entries": entries, "at": datetime.now(timezone.utc).isoformat()},
                           self._need_phrase())

    def import_record(self, blob: str) -> dict:
        """Bring a sealed record onto this device (from export_record or a backup). Its signed calls can be sent again
        from here; it never lets this device sign a NEW call (fail closed: a backup can't prove it is the latest record,
        only that nobody changed it)."""
        r = open_record(blob, self._need_phrase())
        if r.get("owner") != self.address.lower():
            raise ValueError("that record is for another wallet")
        journal = self._read("pending.json", {})
        for k, v in (r.get("entries") or {}).items():
            mine = journal.get(k)
            if mine and mine.get("digest") and v.get("digest") and mine["digest"] != v["digest"]:
                raise RuntimeError(f"two different calls were signed with key #{int(k.split(':')[-1]) + 1}: don't sign again, start a recovery")
            if not mine or (not mine.get("done") and v.get("done")) or (not mine.get("sent") and v.get("sent")):
                journal[k] = {**v, "imported": bool(mine.get("imported")) if mine else True}
        self._write("pending.json", journal)
        return {"entries": len(r.get("entries") or {}), "fresh": None, "at": r.get("at")}

    def restore_record(self) -> dict:
        """Load the record from `backup` and bring it onto this device."""
        if not self.backup:
            raise ValueError("no backup is set (give `backup` to the Agent)")
        blob = self.backup.load(self._backup_ctx())
        return {"nothing": True} if not blob else self.import_record(blob)

    def trust_current_key(self) -> dict:
        """The user's word that no other device signed with the current key and didn't send it. Unblocks signing. Only for
        someone who is sure: if another device signed something with this key that never reached the chain, signing
        again here can let someone forge a third."""
        a = self.vault.account(self.address)
        self._set_fresh(a["index"])
        self._save_backup(False)
        return {"index": a["index"]}

    def _backup_ctx(self) -> dict:
        sign = getattr(self.wallet, "sign_message", None)
        return {"owner": self.address, "vault": self.vault.vault, "chain_id": self.vault.chain_id, "sign": sign}

    def _save_backup(self, required: bool):
        if not self.backup:
            return
        try:
            # merge what's already stored (another device, or this owner's other key chain) so nothing is dropped
            try:
                stored = self.backup.load(self._backup_ctx())
            except Exception:
                stored = None
            if stored:
                self.import_record(stored)
            self.backup.save(self.export_record(), self._backup_ctx())
        except Exception as e:
            if required:
                raise RuntimeError(f"couldn't back up the signing record, so the signature never left this device: {e}") from None

    def record_state(self) -> dict:
        """Can this device sign with the vault's current key? {index, can_sign, why}"""
        a = self.vault.account(self.address)
        if a["key"] == _ZERO:
            return {"index": 0, "can_sign": False, "why": "no vault yet"}
        journal = self._read("pending.json", {})
        kept = journal.get(self._slot(a["index"]))
        if self.freshness:
            st = self._check_slot(a["index"], a["key"], kept if kept and kept.get("key") == a["key"] else None)
            if st == "taken":
                return {"index": a["index"], "can_sign": False, "why": "reserved on chain for a call this device doesn't hold"}
            if st == "ours":
                return {"index": a["index"], "can_sign": True, "why": "a signed call is waiting: it will be sent again"}
            return {"index": a["index"], "can_sign": True, "why": "the key is free on chain: it will be reserved before signing"}
        if kept and kept.get("key") == a["key"]:
            return {"index": a["index"], "can_sign": True, "why": "a signed call is waiting: it will be sent again"}
        if self._knows_unused(a["index"], journal):
            return {"index": a["index"], "can_sign": True, "why": "this device knows the key is unused"}
        return {"index": a["index"], "can_sign": False, "why": "no record of this key on this device"}

    # ---- reserve-then-sign (0.12.0, flytrade/QUANTUM-RECORD-COMMITMENT.md): same rules as the JavaScript agent ----
    # slots are per (owner, key chain, index, KEY) (0.12.1): a recovery's new key at the same index gets a fresh slot
    def _reservation(self, index: int, key: str, block_tag: str = "latest") -> dict:
        try:
            r = self.vault._rpc("eth_call", [{"to": self.freshness["registry"], "data": "0x" + _RESERVATION_SEL + _word(self.address)
                                              + _word(self.vault.vault) + _word(int(index)) + key[2:].lower().rjust(64, "0")}, block_tag])
        except Exception as e:
            raise RuntimeError(f"couldn't read the FreshnessRegistry, so nothing was signed ({e})")
        # at a past block from before the registry existed there is no code: nothing is reserved there yet (the read at
        # "latest", which every signing starts with, still fails closed on an unreadable registry)
        if r == "0x" and block_tag != "latest":
            return {"digest": "0x" + "0" * 64, "deadline": 0, "empty": True}
        if not isinstance(r, str) or len(r) < 2 + 64 * 3:
            raise RuntimeError("couldn't read the FreshnessRegistry, so nothing was signed")
        d = "0x" + r[2:66]
        return {"digest": d, "deadline": int(r[66:130], 16), "empty": int(d, 16) == 0}

    def _reserve(self, index: int, key: str, digest: str, deadline) -> None:
        try:
            r = self.send({"to": self.freshness["registry"], "value": 0, "data": "0x" + _RESERVE_SEL + _word(self.vault.vault)
                           + _word(int(index)) + key[2:].lower().rjust(64, "0") + digest[2:].lower().rjust(64, "0") + _word(int(deadline))})
        except Exception as e:
            try:
                now = self._reservation(index, key)
            except Exception:
                now = None
            if now and not now["empty"] and now["digest"].lower() != digest.lower():
                raise RuntimeError(f"key #{int(index) + 1} was just reserved by another device for another call: this one was not sent")
            raise RuntimeError(f"couldn't reserve key #{int(index) + 1}: {e}")
        del r
        self._settled(index, key, digest)

    def _settled(self, index: int, key: str, digest: str) -> None:
        """Waits until our reservation holds at the chosen finality, read from the registry AT that point of the chain
        (N blocks below the head, or the "safe" / "finalized" block). A reservation a reorg dropped never shows there;
        another device's shows its digest. Either way, and on a timeout, it raises and nothing is sent (0.13.0: the old
        wait went on after 5 minutes anyway)."""
        f = self.freshness
        settle_wait(finality=f["finality"], confirmations=f["confirmations"], poll=f["poll"], timeout=f["timeout"], digest=digest,
                    key_no=int(index) + 1, head=lambda: int(self.vault._rpc("eth_blockNumber", []), 16),
                    has_tag=lambda tag: bool((b := self.vault._rpc("eth_getBlockByNumber", [tag, False])) and b.get("number") is not None),
                    reservation=lambda tag: self._reserved_by(index, key, tag))

    def _reserved_by(self, index: int, key: str, tag: str) -> dict:
        """The reservation as of a past block (a number, or "safe" / "finalized"), from the registry's Reserved events up to
        that block (0.14.3): public Robinhood Chain RPCs keep only recent state, and an eth_call at the safe or finalized
        block fails there. A slot is written once, so an event at or before the block is the reservation at that block."""
        if isinstance(tag, str) and tag.startswith("0x"):
            to = int(tag, 16)
        else:
            b = self.vault._rpc("eth_getBlockByNumber", [tag, False])
            if not b or b.get("number") is None:
                raise RuntimeError(f"this RPC doesn't report \"{tag}\" blocks")
            to = int(b["number"], 16)
        t = lambda v: "0x" + _word(v)
        want = key.lower()[2:].rjust(64, "0")
        frm = self.freshness["from_block"]
        while frm <= to:
            end = min(to, frm + 499_999)
            logs = self.vault._rpc("eth_getLogs", [{"address": self.freshness["registry"], "fromBlock": hex(frm), "toBlock": hex(end),
                                                    "topics": [_RESERVED_TOPIC, t(self.address), t(self.vault.vault), t(int(index))]}])
            if not isinstance(logs, list):
                raise RuntimeError("couldn't read the FreshnessRegistry's events, so nothing was sent")
            for lg in logs:
                d = str(lg.get("data", ""))[2:]
                if d[:64].lower() == want:
                    return {"digest": "0x" + d[64:128], "deadline": int(d[128:192] or "0", 16), "empty": False}
            frm = end + 1
        return {"digest": "0x" + "0" * 64, "deadline": 0, "empty": True}

    def _check_slot(self, index: int, key: str, kept) -> str:
        slot = self._reservation(index, key)
        if slot["empty"]:
            return "free"
        if kept and str(kept.get("digest", "")).lower() == slot["digest"].lower():
            return "ours"
        return "taken"

    def _one_time(self, kind: str, ask, prepare) -> dict:
        a = self.vault.account(self.address)
        if a["key"] == _ZERO:
            raise ValueError("no vault yet: run setup_vault() first")
        journal = self._read("pending.json", {})
        slot = self._slot(a["index"])
        kept = journal.get(slot) if journal.get(slot, {}).get("key") == a["key"] else None
        on_chain = self._check_slot(a["index"], a["key"], kept) if self.freshness else None     # raises: fail closed
        if on_chain == "taken":
            raise RuntimeError(f"key #{a['index'] + 1} is reserved on chain for a call this device doesn't hold (another device signed it). "
                               "Send it from that device, or start a recovery (start_recovery). Nothing was signed.")
        # a reserved call that expired can't be swapped for a new one (the slot names it): send it as it is
        if kept and on_chain != "ours" and int(kept["deadline"]) < self.vault.now() + 60:
            if kept.get("sent"):
                raise RuntimeError(f"key #{a['index'] + 1} signed a {kept['kind']} that expired after it was sent, so that signature "
                                   "may be public. Signing again with this key could let someone forge a third. Start a recovery "
                                   "with a new phrase instead (start_recovery).")
            del journal[slot]
            kept = None
        if kept and (kept["kind"] != kind or (kind != "cancelRecovery" and kept.get("ask") != ask)):
            raise RuntimeError(f"key #{a['index'] + 1} already signed a different {kept['kind']} ({json.dumps(kept.get('ask'))}). "
                               "Call resend_pending() to finish it first; a one-time key can't sign two different calls.")
        if not kept:
            if not self.freshness and not self._knows_unused(a["index"], journal):
                raise NoRecordError(a["index"])
            p = prepare()
            kept = {"kind": p["kind"], "owner": p["owner"], "index": str(p["index"]), "key": p["key"], "digest": p["digest"],
                    "deadline": str(p["deadline"]), "nextKey": p["next_key"], "tx": {**p["tx"], "value": str(p["tx"].get("value", 0))}, "ask": ask, "sent": False,
                    "at": datetime.now(timezone.utc).isoformat()}
            journal[slot] = kept
            self._write("pending.json", journal)          # on disk before any node sees the signature
        if self.freshness and on_chain != "ours":
            self._reserve(a["index"], a["key"], kept["digest"], kept["deadline"])     # mined (and final enough) before it leaves
        elif self.freshness:
            self._settled(a["index"], a["key"], kept["digest"])                       # reserved earlier: final enough now?
        journal[slot] = {**kept, "sent": True}
        self._write("pending.json", journal)
        self._save_backup(True)                        # and backed up before it leaves this device
        r = self.send({**kept["tx"], "value": int(kept["tx"].get("value", 0))})
        after = self._read("pending.json", {})
        after[slot] = {**after.get(slot, {}), "hash": r["hash"], "done": True}
        self._write("pending.json", after)
        self._set_fresh(a["index"] + 1)               # our signature moved the vault to the next key
        self._save_backup(False)
        return {**r, "key_index": a["index"], "kind": kept["kind"]}

    def withdraw(self, token, amount=None, to: str | None = None) -> dict:
        """Withdraw from the vault to the agent's wallet (or `to`). `token` may be a list of (token, amount) pairs."""
        to = to or self.address
        pairs = token if isinstance(token, list) else [(token, amount)]
        tokens = [self.token(t) for t, _ in pairs]
        amounts = [self.units(tk, n) for tk, (_, n) in zip(tokens, pairs)]
        if not _is_addr(to):
            raise ValueError(f"not an address: {to}")
        have = self.vault.balances(self.address, tokens)
        for tk, n in zip(tokens, amounts):
            if have[tk] < n:
                raise ValueError(f"the {self.mode} holds {self.format(tk, have[tk])} of {tk}, less than asked")
        if self.mode == "account":
            calls = [acall.eth(to, n) if t == TOKENS["ETH"] else acall.erc20_transfer(t, to, n) for t, n in zip(tokens, amounts)]
            return {**self.execute(calls, label="send"), "tokens": tokens, "amounts": amounts, "to": to}
        ask = {"tokens": [x.lower() for x in tokens], "amounts": [str(n) for n in amounts], "to": to.lower()}
        phrase = self._need_phrase()
        r = self._one_time("withdraw", ask, lambda: self.vault.prepare_withdraw(phrase, self.address, tokens, amounts, to))
        return {**r, "tokens": tokens, "amounts": amounts, "to": to}

    def pay(self, token, amount, to: str) -> dict:
        """Pay someone straight from the vault."""
        if not _is_addr(to):
            raise ValueError("pay needs a recipient address")
        return self.withdraw(token, amount, to)

    def resend_pending(self) -> dict:
        """Send again a signed call that wasn't mined (after a crash, a timeout, or a revert you have since fixed)."""
        a = self.vault.account(self.address)
        kept = self._read("pending.json", {}).get(self._slot(a["index"]))
        if not kept or kept.get("key") != a["key"]:
            return {"nothing": True}
        return self._one_time(kept["kind"], kept.get("ask"), None)

    def start_recovery(self) -> dict:
        """Lost phrase: a new phrase takes over after 30 days unless the old key cancels it. Saves the new phrase."""
        p = new_phrase()
        r = self.vault.prepare_recovery(p, self.address)
        self._write_text("vault-phrase.next.txt", p + "\n")
        s = self.send(r["tx"])
        return {**s, "new_phrase_file": str(self._file("vault-phrase.next.txt")),
                "note": "after 30 days call finish_recovery(); then the new phrase is the vault's"}

    def finish_recovery(self) -> dict:
        """After the delay: the new phrase's key takes over (give the Agent the new phrase from then on)."""
        r = self.send(finish_account_recovery_tx(self.vault.vault) if self.mode == "account" else finish_recovery_tx(self.vault.vault))
        self._set_fresh(self.vault.account(self.address)["index"])    # the new phrase has never signed
        return r

    def cancel_recovery(self) -> dict:
        phrase = self._need_phrase()
        return self._one_time("cancelRecovery", None, lambda: self.vault.prepare_cancel_recovery(phrase, self.address))

    def status(self) -> dict:
        a = self.vault.account(self.address)
        bal = self.vault.balances(self.address)
        kept = self._read("pending.json", {}).get(self._slot(a["index"]))
        return {
            "address": self.address, "chain_id": self.vault.chain_id, "wallet_eth": self.format(TOKENS["ETH"], self.eth_balance()), "mode": self.mode,
            "vault": {"address": self.vault.vault, "set_up": a["key"] != _ZERO, "key_index": a["index"],
                      "phrase_here": bool(self._phrase_or_none()),
                      "recovery": datetime.fromtimestamp(a["recovery_at"], timezone.utc).isoformat() if a["recovery_at"] else None,
                      "balances": {sym: self.format(addr, bal[addr]) for sym, addr in TOKENS.items()},
                      "pending": ({"kind": kept["kind"], "ask": kept.get("ask"), "sent": bool(kept.get("sent")), "hash": kept.get("hash")}
                                  if kept and kept.get("key") == a["key"] else None),
                      "record": None if a["key"] == _ZERO else ("known" if (kept and kept.get("key") == a["key"])
                                                                or self._knows_unused(a["index"], self._read("pending.json", {})) else "missing"),
                      "backup": bool(self.backup)},
            "log": {"agent_id": self.agent_id, "key": bool(self._log_seed)},
        }

    # ---- the daily log (ERC-8547) ----
    def record_trade(self, symbol: str, side: str, qty="", usd="", price="", tx: str = "", tag: str = "", chain=None, token=None,
                     time=None) -> dict:
        """Add one action to today's (UTC) log."""
        t = time if time is not None else datetime.now(timezone.utc)
        line = trade_line(t, symbol, side, qty, usd, price, tx, tag, chain, token)
        day = line.split("|")[0][:10]
        f = self._file(f"log-{day}.json")
        lines = json.loads(f.read_text("utf-8")) if f.exists() else []
        lines.append(line)
        self._write_text(f"log-{day}.json", json.dumps(lines, indent=1) + "\n")
        return {"day": day, "line": line, "count": len(lines)}

    def _need_log_seed(self) -> str:
        if not self._log_seed:
            raise ValueError("no log key: set FLYAI_LOG_SEED (32-byte hex; make one with generate_key())")
        return self._log_seed

    def log_public_key(self) -> str:
        """The ML-DSA-65 public key to publish in the agent's ERC-8004 registration file."""
        return generate_key(self._need_log_seed())["publicKey"]

    def submit_day(self, day: str | None = None) -> dict:
        """Sign a finished UTC day (default: yesterday) over the agent's wallet and send it to the validators."""
        if self.agent_id is None:
            raise ValueError("set agent_id (FLYAI_AGENT_ID) to the agent's ERC-8004 id")
        d = day or (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
        f = self._file(f"log-{d}.json")
        lines = json.loads(f.read_text("utf-8")) if f.exists() else []
        signed = sign_day(self.agent_id, d, lines, generate_key(self._need_log_seed())["secretKey"], wallets=[self.address])
        return {"day": d, "trades": len(lines), **self.client.submit_day(self.agent_id, signed)}


def agent_tools(agent: Agent) -> list[dict]:
    """Tool definitions (name, description, input_schema) with a `run(input)` each, for any function-calling model
    (Claude's tool use, OpenAI tools, MCP servers). Results are plain JSON."""
    tok = {"type": "string", "description": "FLYAI, ETH, USDG, NVDA, or a token address"}
    amt = {"type": "string", "description": 'amount in token units, e.g. "12.5"'}
    none = {"type": "object", "properties": {}}
    tools = [
        ("vault_status", "The agent's wallet, Quantum Vault balances, key index and any pending signed call.", none,
         lambda i: agent.status()),
        ("vault_setup", "Set up the agent's Quantum Vault (once). Makes and saves a 24-word phrase if there is none.", none,
         lambda i: agent.setup_vault()),
        ("vault_deposit", "Move tokens from the agent's wallet into its Quantum Vault.",
         {"type": "object", "properties": {"token": tok, "amount": amt}, "required": ["token", "amount"]},
         lambda i: agent.deposit(i["token"], str(i["amount"]))),
        ("vault_withdraw", "Take tokens out of the vault, to the agent's wallet or to another address. Uses one post-quantum one-time key.",
         {"type": "object", "properties": {"token": tok, "amount": amt, "to": {"type": "string", "description": "recipient address (default: the agent's wallet)"}},
          "required": ["token", "amount"]},
         lambda i: agent.withdraw(i["token"], str(i["amount"]), i.get("to"))),
        ("wallet_send", "Send ETH or a token from the agent's wallet (not the vault) to an address.",
         {"type": "object", "properties": {"token": tok, "amount": amt, "to": {"type": "string", "description": "recipient address"}}, "required": ["token", "amount", "to"]},
         lambda i: agent.transfer(i["token"], str(i["amount"]), i["to"])),
        ("swap", "Swap tokens in the agent's wallet on Robinhood Chain (through Relay).",
         {"type": "object", "properties": {"from": tok, "to": tok, "amount": {**amt, "description": "amount of `from` to sell, in token units"}}, "required": ["from", "to", "amount"]},
         lambda i: agent.swap(i["from"], i["to"], str(i["amount"]))),
        ("vault_resend_pending", "Send again a signed vault call that wasn't mined.", none, lambda i: agent.resend_pending()),
        ("log_trade", "Record one action in today's post-quantum signed log.",
         {"type": "object", "properties": {"symbol": {"type": "string"}, "side": {"type": "string", "description": "buy, sell, deposit, withdraw…"},
                                           "qty": {"type": "string"}, "usd": {"type": "string"}, "price": {"type": "string"},
                                           "tx": {"type": "string", "description": "transaction hash"}, "tag": {"type": "string"},
                                           "chain": {"type": "string", "description": "CAIP-2 chain, e.g. eip155:4663"},
                                           "token": {"type": "string", "description": "ERC-20 contract address"},
                                           "time": {"type": "string", "description": "ISO time or Unix milliseconds"}}, "required": ["symbol", "side"]},
         lambda i: agent.record_trade(**{k: v for k, v in i.items()
                                         if k in ("symbol", "side", "qty", "usd", "price", "tx", "tag", "chain", "token", "time")})),
    ]
    return [{"name": n, "description": d, "input_schema": s, "run": (lambda f: lambda i=None: _plain(f(i or {})))(f)} for n, d, s, f in tools]


def settle_wait(*, finality: str, confirmations: int, poll: float, timeout, digest: str, key_no: int, head, has_tag, reservation,
                now=time.time, wait=time.sleep) -> None:
    """The finality wait of reserve-then-sign (0.13.0; a hard deadline since 0.14.0, phase 4 review): until our digest
    holds in the registry at the chosen point of the chain. Raises, and nothing is sent, on another digest there, on a
    chain point the RPC doesn't report, or at the deadline, which a slow RPC can't stretch: an answer after it doesn't
    count. Module-level for tests; the chain reads are passed in."""
    want = digest.lower()
    limit = timeout or (300 if finality == "receipt" else 2700 if finality == "safe" else 5400)
    end = now() + limit
    depth = f"{confirmations} blocks deep" if finality == "receipt" else finality
    took = f"{round(limit / 60)} min" if limit >= 60 else f"{round(limit)} s" if limit >= 10 else f"{limit:.1f} s"

    def late():
        return RuntimeError(f"key #{key_no}'s reservation isn't {depth} after {took}: nothing was sent (try again later: it sends the same call)")

    def in_time(fn, *a):
        left = end - now()
        if left <= 0:
            raise late()
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            return ex.submit(fn, *a).result(timeout=left)
        except concurrent.futures.TimeoutError:
            raise late() from None
        finally:
            ex.shutdown(wait=False)

    while True:
        tag = finality
        if finality == "receipt":
            tag = hex(max(0, in_time(head) - confirmations))
        elif not in_time(has_tag, finality):
            raise RuntimeError(f"this RPC doesn't report \"{finality}\" blocks, so the reservation's finality can't be shown: nothing was sent")
        at = in_time(reservation, tag)
        if now() > end:
            raise late()
        if not at["empty"] and at["digest"].lower() == want:
            return
        if not at["empty"]:
            raise RuntimeError(f"key #{key_no} is reserved for another call at the {finality} point of the chain: nothing was sent")
        if now() + poll > end:
            raise late()
        wait(poll)
