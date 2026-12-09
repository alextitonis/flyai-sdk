"""python test_agent.py: the agent's wallet against transactions signed by viem (../agent-vectors.json), plus amounts
and tools. Needs eth-account (pip install flyai-agent-log[agent]); without it, says so and exits 0."""
import json
import sys
import tempfile
from pathlib import Path

try:
    import eth_account  # noqa: F401
except ImportError:
    print("skipped: pip install flyai-agent-log[agent] to test the agent")
    sys.exit(0)

from flyai_agent_log.agent import Agent, KeyWallet, agent_tools, checksum, open_record, record_backup_message, seal_record

failed = 0


def check(name, ok, detail=""):
    global failed
    print(("ok   " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""))
    failed += not ok


def raises(f):
    try:
        f()
    except ValueError:
        return True
    return False


V = json.loads((Path(__file__).parent.parent / "agent-vectors.json").read_text())
for i, c in enumerate(V["cases"]):
    w = KeyWallet(c["privateKey"])
    check(f"vector {i}: address", w.address == c["address"])
    t = {k: (v if k in ("to", "data") else int(v)) for k, v in c["tx"].items()}
    check(f"vector {i}: raw transaction", w.sign_transaction(t) == c["raw"])
check("checksum (EIP-55 example)", checksum("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed") == "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")

with tempfile.TemporaryDirectory() as d:
    a = Agent(private_key=V["cases"][0]["privateKey"], state_dir=d)
    check("Agent address from the key", a.address == V["cases"][0]["address"])
    check("Agent without a key or wallet raises", raises(lambda: Agent()))
    check("token names", a.token("flyai") == "0x0088CE7905025c4B5ea1d49aB6179B6aaADB3B9C")
    check("amounts in token units", a.units(a.token("USDG"), "1.5") == 1_500_000 and a.units(a.token("FLYAI"), "2") == 2 * 10**18)
    check("too many decimals is refused", raises(lambda: a.units(a.token("USDG"), "1.0000001")))
    check("format", a.format(a.token("USDG"), 1_500_000) == "1.5")
    tools = agent_tools(a)
    check("tools", [t["name"] for t in tools] == ["vault_status", "vault_setup", "vault_deposit", "vault_withdraw", "wallet_send", "swap", "vault_resend_pending", "log_trade"]
          and all(t["input_schema"]["type"] == "object" for t in tools))
    r = a.record_trade("FLYAI", "buy", qty="1", time="2026-12-08T10:00:00Z")
    check("record_trade", r["day"] == "2026-12-08" and r["count"] == 1 and len(r["line"].split("|")) == 8)

R = V["record"]
check("record: opens the shared vector (sealed by JavaScript)", open_record(R["blob"], R["phrase"]) == R["record"])
check("record: seal and open again", open_record(seal_record(R["record"], R["phrase"]), R["phrase"]) == R["record"])
check("record: other words can't open it", raises(lambda: open_record(R["blob"], "zoo " * 23 + "vote")))
check("record: backup message", record_backup_message(V["cases"][0]["address"], R["blob"], R["ts"]) == R["message"])
check("record: the message signed as viem signs it", KeyWallet(V["cases"][0]["privateKey"]).sign_message(R["message"]) == R["signature"])

from flyai_agent_log.account import account_cancel_tx, account_key, account_key_context, calls_hash, execute_digest, execute_tx
AV = json.loads((Path(__file__).parent.parent / "account-vectors.json").read_text())
ac = [{"to": c["to"], "value": int(c["value"]), "data": c["data"]} for c in AV["calls"]]
check("account: key context and keys", account_key_context(AV["account"], 0) == AV["ctx0"] and account_key(AV["phrase"], AV["account"], 0) == AV["key0"]
      and account_key(AV["phrase"], AV["account"], 1) == AV["key1"])
check("account: calls hash", calls_hash(ac) == AV["callsHash"])
check("account: execute digest", execute_digest(AV["account"], 0, AV["key0"], ac, int(AV["deadline"]), AV["key1"]) == AV["digest"])
check("account: execute and cancel calldata", execute_tx(AV["account"], ac, int(AV["deadline"]), AV["sig"], AV["key1"])["data"] == AV["executeData"]
      and account_cancel_tx(AV["account"], int(AV["deadline"]), AV["sig"], AV["key1"])["data"] == AV["cancelData"])

print(f"{failed} FAILED" if failed else "all agent checks passed")
sys.exit(1 if failed else 0)
