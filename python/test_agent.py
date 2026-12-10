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

# 0.11.0 fail closed: a restored record lets a device send a signed call it brings again, never sign a new one
import tempfile
from flyai_agent_log.agent import Agent as _Agent
from flyai_agent_log.agent import open_record as _open, seal_record as _seal
from flyai_agent_log.vault import new_phrase as _new_phrase
_phrase, _pk, _VX, _K3 = _new_phrase(), "0x" + "59" * 32, "0x00000000000000000000000000000000000000f7", "0x" + "33" * 32
class _FakeVault:
    vault, chain_id = _VX, 4663
    def account(self, owner): return {"key": _K3, "index": 3}
def _dev():
    a = _Agent(private_key=_pk, phrase=_phrase, state_dir=tempfile.mkdtemp())
    a.vault = _FakeVault()
    return a
A, B = _dev(), _dev()
rid = f"{_VX.lower()}:{A.address.lower()}"
A._write("pending.json", {f"{rid}:2": {"key": "0x" + "22" * 32, "kind": "withdraw", "digest": "0x" + "aa" * 32, "sent": True, "done": True}})
A._write("record.json", {rid: {"fresh": 3}})
check("fail closed: the device that moved the key on may sign with the next one", A.record_state()["can_sign"] is True)
B.import_record(A.export_record())
check("fail closed: a restored record doesn't let another device sign a new call", B.record_state()["can_sign"] is False)
check("fail closed: an exported record carries no fresh index", _open(A.export_record(), _phrase)["fresh"] == {})
C = _dev()
C.import_record(_seal({"v": 2, "owner": A.address.lower(), "fresh": {rid: 3}, "entries": {}, "at": "2026-12-08T00:00:00Z"}, _phrase))
check("fail closed: an older SDK's fresh index is ignored", C.record_state()["can_sign"] is False)
j = A._read("pending.json", {}); j[f"{rid}:3"] = {"key": _K3, "kind": "withdraw", "digest": "0x" + "bb" * 32, "sent": True}; A._write("pending.json", j)
D = _dev(); D.import_record(A.export_record())
check("fail closed: a signed call in the record can still be sent again from the other device", D.record_state()["can_sign"] is True)

# 0.13.0: file writes are atomic and flushed: temp file + fsync + replace, nothing left behind
import os as _os
_d = tempfile.mkdtemp()
_a = _Agent(private_key=_pk, phrase=_phrase, state_dir=_d)
_a._write_text("pending.json", "one\n"); _a._write_text("pending.json", "two\n")
check("file store: the last write wins and no temporary file is left",
      open(_os.path.join(_d, "pending.json"), encoding="utf-8").read() == "two\n" and _os.listdir(_d) == ["pending.json"])
try:
    _Agent(private_key=_pk, phrase=_phrase, state_dir=tempfile.mkdtemp(), freshness={"finality": "soon"}); _bad = False
except ValueError:
    _bad = True
check("freshness finality must be receipt, safe or finalized", _bad)

print(f"{failed} FAILED" if failed else "all agent checks passed")
sys.exit(1 if failed else 0)
