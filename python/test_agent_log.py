"""python -m pytest agentlog/python  (or: python agentlog/python/test_agent_log.py)"""
import json
import os
import pathlib
import stat
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from flyai_agent_log import (agent_file_entry, attestation_leaf, leaf_of, check_log, tamper, day_message, generate_key, merkle_root, root_from_proof, sign_day,  # noqa: E402
                             trade_line, verify_day, fly_message, wallet_set, wallet_set_hash, resolution_list, resolutions_hash)

V = json.loads((pathlib.Path(__file__).parent.parent / "vectors.json").read_text())


def test_vector():
    k = generate_key(V["seed"])
    assert k["publicKey"] == V["public_key"]
    lines = [trade_line(**t) for t in V["trades"]]
    assert lines == V["lines"]
    assert merkle_root(lines) == V["root"]
    assert day_message(V["agent"], V["day"], len(lines), V["root"]) == V["message"]
    assert verify_day({"day": V["day"], "trades": lines, "root": V["root"], "message": V["message"], "signature": V["signature"]},
                      V["agent"], V["public_key"])
    assert merkle_root([]) == V["empty_root"]
    assert root_from_proof(V["proof_check"]["leaf"], V["proof_check"]["proof"]) == merkle_root(["a", "b", "c"])


def test_sign_and_tamper():
    k = generate_key()
    lines = [trade_line("2026-12-03T04:00:00.000Z", "NVDA", "buy", 1, 10.0, 10, "0x" + "cd" * 32, "x")]
    assert lines[0].split("|")[4] == "10"          # 10.0 is written as JavaScript writes it
    s = sign_day(7, "2026-12-03", lines, k["secretKey"])
    assert verify_day(s, 7, k["publicKey"])
    assert not verify_day(s, 8, k["publicKey"])
    assert not verify_day(dict(s, trades=[lines[0].replace("|NVDA|", "|TSLA|")]), 7, k["publicKey"])
    assert agent_file_entry(k["publicKey"])["postQuantum"]["alg"] == "ML-DSA-65"
    # times written as JavaScript writes them: Unix ms and naive datetimes as UTC
    from datetime import datetime
    assert trade_line(1764720000123, "X", "buy").split("|")[0] == "2025-12-03T00:00:00.123Z"
    assert trade_line(datetime(2025, 12, 3, 0, 0, 0, 123456), "X", "buy").split("|")[0] == "2025-12-03T00:00:00.123Z"
    try:
        trade_line("t", "A|B", "buy")
        assert False
    except ValueError:
        pass


def test_check_log():
    """A real published fly day (fly #615, 2026-12-04), checked offline: genuine, and each wrong copy fails where it should."""
    fx = json.loads((pathlib.Path(__file__).parent.parent / "log-fixture.json").read_text())

    def fails(log):
        return ",".join(c["id"] for c in check_log(log, on_chain=False)["checks"] if c["ok"] is False)

    assert check_log(fx, on_chain=False)["ok"], "a real published day checks out"
    assert fails(tamper(fx, "trade")) == "lines"
    assert fails(tamper(fx, "signature")) == "signature"
    assert fails(tamper(fx, "root")) == "signature,lines,proof"

    # ERC-8547 pq-leaf-v2: the leaf commits to the signature, so a validated day's proof fails for a changed signature
    assert attestation_leaf(V["message"], V["signature"]) == V["attestation_leaf_v2"] == leaf_of("pq-leaf-v2", V["message"], V["signature"])
    proof = [{"hash": "0x" + "ab" * 32, "left": False}]
    leaf = attestation_leaf(fx["message"], fx["signature"])
    with_v = {**fx, "validated": {"leaf_format": "pq-leaf-v2", "leaf": leaf, "root": root_from_proof(leaf, proof), "proof": proof, "in_day": True}}
    assert next(c for c in check_log(with_v, on_chain=False)["checks"] if c["id"] == "proof:validated")["ok"] is True
    assert fails(tamper(with_v, "signature")) == "signature,proof:validated"
    # 0.4.0: a line with chain also names the token (10 fields, lowercase); without chain it stays 8
    ten = trade_line(0, "NVDA", "buy", tx="0x" + "1" * 64, chain="eip155:4663", token="0xABC0000000000000000000000000000000000001").split("|")
    assert len(ten) == 10 and ten[8] == "eip155:4663" and ten[9] == "0xabc0000000000000000000000000000000000001"
    assert len(trade_line(0, "NVDA", "buy").split("|")) == 8


def test_v2_wallet_set():
    """0.5.0: version 2 messages sign the agent's wallet set (ERC-8547); same vector as the JavaScript package."""
    w = V["v2"]
    k = generate_key(V["seed"])
    lines = V["lines"]
    assert wallet_set(w["wallets_in"]) == w["wallets"]
    assert wallet_set_hash(w["wallets_in"]) == w["wallet_set_hash"] == "0x8f8424815a20dc3e774e893db7046c489d9b0b45c1ac49287461ca1f4eecbdd3"
    assert day_message(V["agent"], V["day"], len(lines), V["root"], w["wallets"]) == w["message"]
    s2 = sign_day(V["agent"], V["day"], lines, k["secretKey"], wallets=w["wallets_in"])
    assert s2["wallets"] == w["wallets"] and s2["message"] == w["message"]
    assert verify_day({"day": V["day"], "trades": lines, "root": V["root"], "wallets": w["wallets"], "message": w["message"],
                       "signature": w["signature"]}, V["agent"], V["public_key"])   # made by the JavaScript package
    assert verify_day(s2, V["agent"], k["publicKey"])
    assert not verify_day({**s2, "wallets": w["wallets"][1:]}, V["agent"], k["publicKey"])
    assert not verify_day({k2: v2 for k2, v2 in s2.items() if k2 != "wallets"}, V["agent"], k["publicKey"])
    try:
        sign_day(V["agent"], V["day"], lines, k["secretKey"], wallets=["0x12"])
        raise AssertionError("a non-address was accepted")
    except ValueError:
        pass
    ten = trade_line(0, "NVDA", "buy", tx="0x" + "1" * 64, chain="eip155:4663", token="0x" + "a" * 40)
    assert verify_day(sign_day(V["agent"], V["day"], [ten], k["secretKey"]), V["agent"], k["publicKey"])
    log2 = {"agent": V["agent"], "day": V["day"], "public_key": k["publicKey"], "trades": lines, "root": V["root"],
            "message": s2["message"], "signature": s2["signature"], "signed_wallets": s2["wallets"], "validation": {"status": "valid"}}
    fails = lambda l: ",".join(c["id"] for c in check_log(l, on_chain=False)["checks"] if c["ok"] is False)  # noqa: E731
    assert fails(log2) == ""
    assert fails({**log2, "signed_wallets": None}) == "message" and fails({**log2, "signed_wallets": w["wallets"][1:]}) == "message"
    assert list(json.loads(fly_message(1, V["day"], 1, V["root"], w["wallets"]))) == ["v", "kind", "fly", "day", "wallets", "trades", "root"]


def test_v3_resolutions():
    """0.10.0: version 3 adds resolutions of earlier days' unsigned wallets (ERC-8547); same vector as the JavaScript package."""
    w, r3 = V["v2"], V["v3"]
    k = generate_key(V["seed"])
    lines = V["lines"]
    assert resolution_list(r3["resolutions_in"], V["day"]) == r3["resolutions"]
    assert resolutions_hash(r3["resolutions_in"]) == r3["resolutions_hash"]
    assert day_message(V["agent"], V["day"], len(lines), V["root"], w["wallets"], r3["resolutions"]) == r3["message"]
    s3 = sign_day(V["agent"], V["day"], lines, k["secretKey"], wallets=w["wallets_in"], resolutions=r3["resolutions_in"])
    assert s3["message"] == r3["message"] and s3["resolutions"] == r3["resolutions"]
    assert verify_day({"day": V["day"], "trades": lines, "root": V["root"], "wallets": w["wallets"], "resolutions": r3["resolutions"],
                       "message": r3["message"], "signature": r3["signature"]}, V["agent"], V["public_key"])   # made by the JavaScript package
    assert verify_day(s3, V["agent"], k["publicKey"])
    flipped = [dict(x, **{"as": "disown" if x["as"] == "adopt" else "adopt"}) if i else x for i, x in enumerate(s3["resolutions"])]
    assert not verify_day({**s3, "resolutions": flipped}, V["agent"], k["publicKey"])
    try:
        sign_day(V["agent"], V["day"], lines, k["secretKey"], wallets=w["wallets_in"], resolutions=[{"day": V["day"], "wallet": w["wallets"][0], "as": "adopt"}])
        raise AssertionError("a resolution of the same day was accepted")
    except ValueError:
        pass


def test_small_numbers_written_as_javascript():
    # String(v) in the JS package: decimal down to 1e-6, then an exponent with no leading zero. Python's repr
    # switches to an exponent below 1e-4 and pads it (1e-05), so the two packages made different lines (and roots).
    for v, want in [(0.0001, "0.0001"), (0.00001, "0.00001"), (1e-6, "0.000001"), (1e-7, "1e-7"),
                    (1.23e-10, "1.23e-10"), (-0.00001, "-0.00001"), (10.0, "10"), (1e21, "1e+21"), (0.5, "0.5"), (123.456, "123.456")]:
        assert trade_line("t", "X", "buy", qty=v).split("|")[3] == want, v


def test_keygen_force_tightens_an_existing_key_files_permissions():
    if os.name != "posix":
        return
    import tempfile
    from flyai_agent_log.__main__ import main
    with tempfile.TemporaryDirectory() as d:
        key = pathlib.Path(d) / "agent-key.json"
        key.write_text("old key\n")
        os.chmod(key, 0o644)
        assert main(["keygen", "--key", str(key), "--force"]) == 0
        assert stat.S_IMODE(key.stat().st_mode) == 0o600


def test_decimals_and_big_ints_written_as_javascript():
    from decimal import Decimal
    for v, want in [(Decimal("10.0"), "10"), (Decimal("0.0000100"), "0.00001"), (Decimal("1E-16"), "1e-16"), (Decimal("1E+2"), "100"),
                    (Decimal("-0.00001"), "-0.00001"), (Decimal("0.00"), "0"), (10**21, "1e+21"), (-(10**21), "-1e+21"),
                    (12345678901234567890, "12345678901234567000"), (2**53, str(2**53)), (42, "42")]:
        assert trade_line("t", "X", "buy", qty=v).split("|")[3] == want, v


def test_sign_day_uses_the_utc_day_of_an_aware_datetime():
    from datetime import date, datetime, timedelta, timezone
    k = generate_key()
    lines = [trade_line("2026-12-02T18:00:00.000Z", "NVDA", "buy", 1, 10, 10, "0x" + "cd" * 32, "x")]
    day = lambda d: sign_day(7, d, lines, k["secretKey"])["day"]
    assert day(datetime(2026, 12, 3, 1, 30, tzinfo=timezone(timedelta(hours=7)))) == "2026-12-02"
    assert day(datetime(2026, 12, 2, 20, 30, tzinfo=timezone(timedelta(hours=-5)))) == "2026-12-03"
    assert day(datetime(2026, 12, 3, 1, 30)) == "2026-12-03"
    assert day(date(2026, 12, 3)) == "2026-12-03"


def test_vault_phrase_force_tightens_an_existing_phrase_files_permissions():
    if os.name != "posix":
        return
    import tempfile
    from flyai_agent_log.vault_cli import main as vault_main
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "vault-phrase.txt"
        f.write_text("old\n")
        os.chmod(f, 0o644)
        assert vault_main(["phrase", "--phrase-file", str(f), "--force"]) == 0
        assert stat.S_IMODE(f.stat().st_mode) == 0o600 and len(f.read_text().split()) == 24


def test_v4_fly_identity():
    """Version 4 (review 12-12): a fly's message signs chain, registry and its ERC-8004 agent id; same text as JavaScript."""
    import json, os, subprocess
    from dilithium_py.ml_dsa import ML_DSA_65
    from flyai_agent_log import fly_message, check_log
    w = ["0x9906993c5be8639105fc513cea7f6ca84dd54a40"]
    root = "0x" + "ab" * 32
    m4 = fly_message(483, "2026-12-13", 2, root, w, 20801)
    keys = list(json.loads(m4).keys())
    assert keys == ["v", "kind", "fly", "chain", "registry", "agent", "day", "wallets", "trades", "root"], keys
    js = subprocess.run(["node", "-e", f"import('./index.js').then(m => process.stdout.write(m.flyMessage(483, '2026-12-13', 2, '{root}', {json.dumps(w)}, 20801)))"],
                        capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), "..")).stdout
    assert js == m4, (js, m4)
    pk, sk = ML_DSA_65.key_derive(bytes([7]) * 32)
    lines = ["a", "b"]
    from flyai_agent_log import merkle_root
    r = merkle_root(lines)
    msg = fly_message(483, "2026-12-13", 2, r, w, 20801)
    log = {"fly": 483, "fly_agent": 20801, "day": "2026-12-13", "public_key": "0x" + pk.hex(), "trades": lines, "root": r, "message": msg,
           "signature": "0x" + ML_DSA_65.sign(sk, msg.encode(), deterministic=True).hex(), "signed_wallets": w, "validation": {"status": "valid"}}
    fails = lambda l: [c["id"] for c in check_log(l, on_chain=False)["checks"] if c["ok"] is False]
    assert fails(log) == [], fails(log)
    assert fails({**log, "fly_agent": 20844}) == ["message"]
    assert fails({k: v for k, v in log.items() if k != "fly_agent"}) == ["message"]
    if os.environ.get("ONCHAIN"):
        ident = next(c for c in check_log(log)["checks"] if c["id"] == "identity")
        assert ident["ok"] is True, ident
    print("ok   v4: fly identity signed, same text as JavaScript, checked offline" + (" and on chain" if os.environ.get("ONCHAIN") else ""))


def test_v5_fly_identity_and_resolutions():
    import json, os, subprocess
    from dilithium_py.ml_dsa import ML_DSA_65
    w = ["0x9906993c5be8639105fc513cea7f6ca84dd54a40"]
    rr = [{"day": "2026-12-12", "wallet": w[0], "as": "adopt"}]
    root = "0x" + "ab" * 32
    m5 = fly_message(483, "2026-12-13", 2, root, w, 20801, rr)
    parsed = json.loads(m5)
    assert parsed["v"] == 5 and parsed["agent"] == 20801
    assert parsed["resolves"] == resolutions_hash(rr)
    js = subprocess.run(["node", "-e", f"import('./index.js').then(m => process.stdout.write(m.flyMessage(483, '2026-12-13', 2, '{root}', {json.dumps(w)}, 20801, {json.dumps(rr)})))"],
                        capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), "..")).stdout
    assert js == m5, (js, m5)
    pk, sk = ML_DSA_65.key_derive(bytes([8]) * 32)
    lines = ["a", "b"]
    r = merkle_root(lines)
    m5 = fly_message(483, "2026-12-13", 2, r, w, 20801, rr)
    log = {"fly": 483, "fly_agent": 20801, "day": "2026-12-13", "public_key": "0x" + pk.hex(), "trades": lines, "root": r, "message": m5,
           "signature": "0x" + ML_DSA_65.sign(sk, m5.encode(), deterministic=True).hex(), "signed_wallets": w, "resolutions": rr,
           "validation": {"status": "valid"}}
    fails = [c["id"] for c in check_log(log, on_chain=False)["checks"] if c["ok"] is False]
    assert fails == [], fails
    assert json.loads(fly_message(483, "2026-12-13", 2, root, w, 20801, []))["v"] == 4
    try:
        fly_message(483, "2026-12-13", 2, root, w, None, rr)
        raise AssertionError("v5 resolutions without identity were accepted")
    except ValueError:
        pass
    print("ok   v5: fly identity and resolutions signed, same text as JavaScript")


if __name__ == "__main__":
    test_v4_fly_identity()
    test_v5_fly_identity_and_resolutions()
    test_vector()
    test_sign_and_tamper()
    test_check_log()
    test_v2_wallet_set()
    test_v3_resolutions()
    test_small_numbers_written_as_javascript()
    test_keygen_force_tightens_an_existing_key_files_permissions()
    test_decimals_and_big_ints_written_as_javascript()
    test_sign_day_uses_the_utc_day_of_an_aware_datetime()
    test_vault_phrase_force_tightens_an_existing_phrase_files_permissions()
    print("all ok")
