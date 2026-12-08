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

import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import SERVER, Client, generate_key, sign_day, trade_line
from .vault import (CHAIN_ID, RPC, TOKENS, VAULT, Vault, _k, approve_tx, deposit_eth_tx, deposit_tx, new_phrase,
                    phrase_valid, setup_tx)

_ZERO = "0x" + "00" * 32
_DECIMALS = {TOKENS["ETH"]: 18, TOKENS["FLYAI"].lower(): 18, TOKENS["USDG"].lower(): 6, TOKENS["NVDA"].lower(): 18}


def _is_addr(a) -> bool:
    s = str(a)
    return len(s) == 42 and s.startswith("0x") and all(c in "0123456789abcdefABCDEF" for c in s[2:])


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


class Agent:
    def __init__(self, private_key: str | None = None, wallet=None, phrase: str | None = None, log_seed: str | None = None,
                 agent_id: int | None = None, state_dir: str = ".flyai-agent", rpc: str = RPC, vault: str = VAULT,
                 chain_id: int = CHAIN_ID, server: str = SERVER):
        self.wallet = wallet or (KeyWallet(private_key, rpc, chain_id) if private_key else None)
        if not self.wallet or not getattr(self.wallet, "address", None) or not hasattr(self.wallet, "send_transaction"):
            raise ValueError("give private_key, or a wallet with address and send_transaction")
        self.address = checksum(self.wallet.address)
        self.vault = Vault(rpc=rpc, vault=vault, chain_id=chain_id)
        self.state_dir = Path(state_dir)
        self.agent_id = None if agent_id in (None, "") else int(agent_id)
        self._phrase = phrase
        self._log_seed = log_seed
        self.client = Client(server)

    @classmethod
    def from_env(cls, env=None, **extra) -> "Agent":
        """FLYAI_AGENT_KEY, FLYAI_VAULT_PHRASE, FLYAI_LOG_SEED, FLYAI_AGENT_ID, FLYAI_STATE_DIR, FLYAI_RPC."""
        env = os.environ if env is None else env
        if not env.get("FLYAI_AGENT_KEY") and "wallet" not in extra and "private_key" not in extra:
            raise ValueError("set FLYAI_AGENT_KEY to the agent wallet's private key")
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
        f = self._file(name)
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as h:
            h.write(text)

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

    # ---- vault ----
    def setup_vault(self) -> dict:
        """Set the vault up once. Makes and saves a 24-word phrase if there is none. Safe to call again."""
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
        out = {**r, "address": self.address, "phrase_file": str(self._file("vault-phrase.txt")) if made else None}
        if made:
            out["note"] = "24 new words saved: back them up offline. With this wallet they are the only way to take tokens out."
        return out

    def deposit(self, token, amount) -> dict:
        """Deposit `amount` of `token` (approves first when needed). Tokens other than FLYAI need 200,000 FLYAI in the vault."""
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

    def _one_time(self, kind: str, ask, prepare) -> dict:
        a = self.vault.account(self.address)
        if a["key"] == _ZERO:
            raise ValueError("no vault yet: run setup_vault() first")
        journal = self._read("pending.json", {})
        slot = self._slot(a["index"])
        kept = journal.get(slot) if journal.get(slot, {}).get("key") == a["key"] else None
        if kept and int(kept["deadline"]) < self.vault.now() + 60:
            if kept.get("sent"):
                raise RuntimeError(f"key #{a['index'] + 1} signed a {kept['kind']} that expired after it was sent, so that signature "
                                   "may be public. Signing again with this key could let someone forge a third. Start a recovery "
                                   "with a new phrase instead (start_recovery).")
            del journal[slot]
            kept = None
        if kept and (kept["kind"] != kind or (kind == "withdraw" and kept.get("ask") != ask)):
            raise RuntimeError(f"key #{a['index'] + 1} already signed a different {kept['kind']} ({json.dumps(kept.get('ask'))}). "
                               "Call resend_pending() to finish it first; a one-time key can't sign two different calls.")
        if not kept:
            p = prepare()
            kept = {"kind": p["kind"], "owner": p["owner"], "index": str(p["index"]), "key": p["key"], "digest": p["digest"],
                    "deadline": str(p["deadline"]), "nextKey": p["next_key"], "tx": {**p["tx"], "value": str(p["tx"].get("value", 0))}, "ask": ask, "sent": False,
                    "at": datetime.now(timezone.utc).isoformat()}
            journal[slot] = kept
            self._write("pending.json", journal)          # on disk before any node sees the signature
        journal[slot] = {**kept, "sent": True}
        self._write("pending.json", journal)
        r = self.send({**kept["tx"], "value": int(kept["tx"].get("value", 0))})
        after = self._read("pending.json", {})
        after[slot] = {**after.get(slot, {}), "hash": r["hash"], "done": True}
        self._write("pending.json", after)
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
                raise ValueError(f"the vault holds {self.format(tk, have[tk])} of {tk}, less than asked")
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

    def cancel_recovery(self) -> dict:
        phrase = self._need_phrase()
        return self._one_time("cancelRecovery", None, lambda: self.vault.prepare_cancel_recovery(phrase, self.address))

    def status(self) -> dict:
        a = self.vault.account(self.address)
        bal = self.vault.balances(self.address)
        kept = self._read("pending.json", {}).get(self._slot(a["index"]))
        return {
            "address": self.address, "chain_id": self.vault.chain_id, "wallet_eth": self.format(TOKENS["ETH"], self.eth_balance()),
            "vault": {"address": self.vault.vault, "set_up": a["key"] != _ZERO, "key_index": a["index"],
                      "phrase_here": bool(self._phrase_or_none()),
                      "recovery": datetime.fromtimestamp(a["recovery_at"], timezone.utc).isoformat() if a["recovery_at"] else None,
                      "balances": {sym: self.format(addr, bal[addr]) for sym, addr in TOKENS.items()},
                      "pending": ({"kind": kept["kind"], "ask": kept.get("ask"), "sent": bool(kept.get("sent")), "hash": kept.get("hash")}
                                  if kept and kept.get("key") == a["key"] else None)},
            "log": {"agent_id": self.agent_id, "key": bool(self._log_seed)},
        }

    # ---- the daily log (ERC-8547) ----
    def record_trade(self, symbol: str, side: str, qty="", usd="", price="", tx: str = "", tag: str = "", chain=None, token=None,
                     time=None) -> dict:
        """Add one action to today's (UTC) log."""
        t = time or datetime.now(timezone.utc)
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
        ("vault_resend_pending", "Send again a signed vault call that wasn't mined.", none, lambda i: agent.resend_pending()),
        ("log_trade", "Record one action in today's post-quantum signed log.",
         {"type": "object", "properties": {"symbol": {"type": "string"}, "side": {"type": "string", "description": "buy, sell, deposit, withdraw…"},
                                           "qty": {"type": "string"}, "usd": {"type": "string"}, "price": {"type": "string"},
                                           "tx": {"type": "string", "description": "transaction hash"}}, "required": ["symbol", "side"]},
         lambda i: agent.record_trade(**{k: v for k, v in i.items() if k in ("symbol", "side", "qty", "usd", "price", "tx")})),
    ]
    return [{"name": n, "description": d, "input_schema": s, "run": (lambda f: lambda i=None: _plain(f(i or {})))(f)} for n, d, s, f in tools]
