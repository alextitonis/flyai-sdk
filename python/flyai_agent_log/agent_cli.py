"""`flyai-agent-log agent <command>`: the agent's wallet, Quantum Vault and daily log in one-line commands (JSON out).
The same commands as the JavaScript package's agent-cli.js. Keys come from the environment, never from arguments:

  FLYAI_AGENT_KEY     the agent wallet's private key (sends the transactions; needs a little ETH on Robinhood Chain)
  FLYAI_VAULT_PHRASE  the 24-word quantum phrase (else <state dir>/vault-phrase.txt; `setup` makes one)
  FLYAI_LOG_SEED      32-byte hex seed of the ML-DSA-65 log key (for log-key and submit)
  FLYAI_AGENT_ID      the agent's ERC-8004 id (for submit)

  status | setup | deposit --token T --amount N | withdraw --token T --amount N [--to 0x..] | pay --token T --amount N --to 0x..
  resend | recover | cancel-recovery | log --symbol S --side SIDE [--qty --usd --price --tx --tag] | log-key | submit [--day D] | tools
Common: --state-dir .flyai-agent, --rpc URL. Sending needs: pip install flyai-agent-log[agent]
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import agent_file_entry
from .agent import Agent, _plain, agent_tools

COMMANDS = ["status", "setup", "deposit", "withdraw", "pay", "resend", "recover", "cancel-recovery", "log", "log-key", "submit", "tools"]


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="flyai-agent-log agent")
    p.add_argument("command", choices=COMMANDS)
    for a in ("token", "amount", "to", "symbol", "side", "qty", "usd", "price", "tx", "tag", "day", "state-dir", "rpc"):
        p.add_argument("--" + a)
    o = p.parse_args(argv)

    def need(k):
        v = getattr(o, k)
        if v is None:
            raise ValueError(f"--{k} is needed")
        return v

    extra = {}
    if o.state_dir:
        extra["state_dir"] = o.state_dir
    if o.rpc:
        extra["rpc"] = o.rpc
    try:
        a = Agent.from_env(os.environ, **extra)
        c = o.command
        if c == "status": r = a.status()
        elif c == "setup": r = a.setup_vault()
        elif c == "deposit": r = a.deposit(need("token"), need("amount"))
        elif c == "withdraw": r = a.withdraw(need("token"), need("amount"), o.to)
        elif c == "pay": r = a.pay(need("token"), need("amount"), need("to"))
        elif c == "resend": r = a.resend_pending()
        elif c == "recover": r = a.start_recovery()
        elif c == "cancel-recovery": r = a.cancel_recovery()
        elif c == "log": r = a.record_trade(need("symbol"), need("side"), o.qty or "", o.usd or "", o.price or "", o.tx or "", o.tag or "")
        elif c == "log-key":
            pk = a.log_public_key()
            r = {"publicKey": pk, "agentFileEntry": agent_file_entry(pk, wallets=[a.address])}
        elif c == "submit": r = a.submit_day(o.day)
        else: r = [{k: v for k, v in t.items() if k != "run"} for t in agent_tools(a)]
        print(json.dumps(_plain(r), indent=2))
        return 0
    except Exception as e:
        print(str(e), file=sys.stderr)
        return 1
