"use client";
// A Quantum Vault wallet for Robinhood Chain on flyai-agent-log. The vault IS the wallet: balances are what the vault
// holds, sending pays from the vault (each payment signed with a post-quantum one-time key), converting takes tokens
// out, swaps them and puts the result back. The browser holds the key and the 24 words, encrypted with your password.
//
// The vault only credits deposits its owner makes, so the owner's address is where funds arrive ("Receive"): anything
// that lands there is shown as waiting, and one tap moves it into the vault. That address also pays the gas.
import { useCallback, useEffect, useRef, useState } from "react";
import { Agent, addressOf, flyaiBackup, localStorageStore } from "flyai-agent-log/agent-core";
import { TOKENS, newPhrase, phraseValid } from "flyai-agent-log/vault";
import { forget, saved, seal, unseal } from "../lib/keystore.js";
import { activity, addressLink, tokens as explorerTokens, txLink } from "../lib/explorer.js";

const DEFAULT_RPC = "https://rpc.mainnet.chain.robinhood.com";
// fly.ai's server keeps the sealed signing record (sealed with the 24 words before it leaves this browser)
const MINE = "https://flyai-mine.fly.dev";
async function backupAvailable(owner) {
  try {
    const r = await fetch(`${MINE}/api/vault/record/${owner.toLowerCase()}`);
    if (r.ok) return true;
    return r.status === 404 && /no record stored/.test((await r.json()).error || "");
  } catch { return false; }
}
const rpcUrl = () => (typeof window !== "undefined" && new URLSearchParams(location.search).get("rpc")) || DEFAULT_RPC;
const short = (a) => (a ? a.slice(0, 6) + "…" + a.slice(-4) : "");
const isAddr = (a) => /^0x[0-9a-fA-F]{40}$/.test(String(a || "").trim());
const same = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
const BASE = [
  { address: TOKENS.FLYAI, symbol: "FLYAI", name: "fly.ai", decimals: 18 },
  { address: TOKENS.ETH, symbol: "ETH", name: "Ether", decimals: 18 },
  { address: TOKENS.USDG, symbol: "USDG", name: "Global Dollar", decimals: 6 },
  { address: TOKENS.NVDA, symbol: "NVDA", name: "NVIDIA", decimals: 18 },
];
// Gas, from the chain's gas price: a vault withdrawal (67 hash chains checked on chain) is the costliest call, under
// about 700,000 gas; the wallet offers up to twice the gas price. Keep enough outside the vault for 10 of them
// (at least 0.0005 ETH), and say "low" below what one needs.
const WITHDRAW_GAS = 700_000n;
const gasNeeds = (gasPrice) => {
  const one = WITHDRAW_GAS * gasPrice * 2n;
  const reserve = one * 10n > 5n * 10n ** 14n ? one * 10n : 5n * 10n ** 14n;
  return { one, reserve };
};
const customKey = (a) => `flyai-wallet:${a.toLowerCase()}:custom-tokens`;
const fmt = (n, d) => {
  const s = BigInt(n).toString().padStart(d + 1, "0"), w = s.slice(0, s.length - d), f = s.slice(s.length - d).replace(/0+$/, "").slice(0, 6);
  return Number(w).toLocaleString("en-US") + (f ? "." + f : "");
};
const plainAmount = (n, d) => fmt(n, d).replace(/,/g, "");
const errText = (e) => String((e && e.message) || e).replace(/^Error: /, "").slice(0, 300);

function makeAgent(secrets) {
  return new Agent({ privateKey: secrets.privateKey, phrase: secrets.phrase, rpc: rpcUrl(),
    store: localStorageStore(`flyai-wallet:${secrets.address.toLowerCase()}:`) });
}

// ---------------------------------------------------------------------------------------------------------------------

export default function Page() {
  const [ready, setReady] = useState(false);
  const [box, setBox] = useState(null);
  const [secrets, setSecrets] = useState(null);
  const password = useRef(null);
  useEffect(() => { setBox(saved()); setReady(true); }, []);
  if (!ready) return null;
  const unlocked = (s, pw) => { password.current = pw; setSecrets(s); setBox(saved()); };
  const lock = () => { password.current = null; setSecrets(null); };
  return (
    <div className="wrap">
      <div className="top">
        <div className="brand">fly<span>.</span>ai Quantum Vault</div>
        <span className="pill small">Robinhood Chain{rpcUrl() !== DEFAULT_RPC ? " (custom RPC)" : ""}</span>
      </div>
      {!box ? <Onboard onDone={unlocked} /> : !secrets ? <Unlock address={box.address} onDone={unlocked} /> :
        <VaultWallet secrets={secrets} onLock={lock} onForget={() => { forget(); lock(); setBox(null); }} />}
      <p className="dim small" style={{ marginTop: 24 }}>
        Built on <a href="https://github.com/alextitonis/flyai-sdk">flyai-agent-log</a>. Your key and 24 words stay in this
        browser, encrypted with your password. A test app: use small amounts.
      </p>
    </div>
  );
}

function Words({ phrase }) {
  return <div className="words">{phrase.split(" ").map((w, i) => <span key={i}><b>{i + 1}</b>{w}</span>)}</div>;
}

function Onboard({ onDone }) {
  const [mode, setMode] = useState("new");
  const [step, setStep] = useState(1);
  const [key, setKey] = useState("");
  const [words, setWords] = useState("");
  const [made, setMade] = useState(null);
  const [wrote, setWrote] = useState(false);
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const checkPassword = () => {
    if (pw.length < 8) throw new Error("use a password of at least 8 characters");
    if (pw !== pw2) throw new Error("the passwords don't match");
  };
  const finish = async (privateKey, phrase) => {
    setBusy(true);
    const s = { address: addressOf(privateKey), privateKey, phrase };
    await seal(s, pw);
    onDone(s, pw);
  };
  const next = async () => {
    setErr("");
    try {
      checkPassword();
      if (mode === "new") {
        const privateKey = "0x" + Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");
        setMade({ privateKey, phrase: newPhrase() });
        setStep(2);
        return;
      }
      let k = key.trim();
      if (!/^(0x)?[0-9a-fA-F]{64}$/.test(k)) throw new Error("the vault's key is 64 hex characters");
      if (!k.startsWith("0x")) k = "0x" + k;
      const p = words.trim().toLowerCase().split(/\s+/).join(" ");
      if (!phraseValid(p)) throw new Error("that isn't 24 valid words (a word mistyped?)");
      const probe = makeAgent({ address: addressOf(k), privateKey: k, phrase: p });
      const a = await probe.vault.account(probe.address);
      if (!/^0x0{64}$/.test(a.key) && !(await probe.vault.phraseMatches(p, probe.address))) throw new Error("these 24 words aren't the ones behind this vault");
      await finish(k, p);
    } catch (e) { setErr(errText(e)); setBusy(false); }
  };

  if (step === 2 && made) {
    return (
      <div className="card">
        <h2>Your 24 words</h2>
        <p className="dim">These are the vault's post-quantum key. With them and this browser's key, tokens come out of the vault; without them, nobody can move them, not even someone who breaks the key.</p>
        <Words phrase={made.phrase} />
        <div className="msg warn">Write them down, offline. You'll also find them, and the key, in Settings.</div>
        <label className="row" style={{ color: "var(--text)" }}><input type="checkbox" style={{ width: "auto" }} checked={wrote} onChange={(e) => setWrote(e.target.checked)} /> I wrote them down</label>
        <div className="row" style={{ marginTop: 10 }}>
          <button className="primary" disabled={!wrote || busy} onClick={() => finish(made.privateKey, made.phrase).catch((e) => { setErr(errText(e)); setBusy(false); })}>{busy ? "Encrypting…" : "Create my vault"}</button>
        </div>
        {err && <div className="msg err">{err}</div>}
      </div>
    );
  }
  return (
    <div className="card">
      <h2>A wallet that is a Quantum Vault</h2>
      <p className="dim">Everything you hold sits in fly.ai's Quantum Vault on Robinhood Chain. Moving it out needs two keys: this browser's key AND a post-quantum one-time signature from 24 words.</p>
      <div className="tabs">
        <button className={mode === "new" ? "on" : ""} onClick={() => setMode("new")}>Create a vault</button>
        <button className={mode === "restore" ? "on" : ""} onClick={() => setMode("restore")}>Restore a vault</button>
      </div>
      {mode === "restore" && (
        <>
          <label>The vault's key (its owner wallet's private key)</label>
          <input type="password" value={key} onChange={(e) => setKey(e.target.value)} placeholder="0x…" autoComplete="off" />
          <label>The 24 words</label>
          <textarea value={words} onChange={(e) => setWords(e.target.value)} placeholder="word1 word2 …" />
        </>)}
      <label>Password (unlocks the vault in this browser)</label>
      <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" />
      <label>Password again</label>
      <input type="password" value={pw2} onChange={(e) => setPw2(e.target.value)} autoComplete="new-password" onKeyDown={(e) => e.key === "Enter" && next()} />
      <div className="row" style={{ marginTop: 14 }}><button className="primary" disabled={busy} onClick={next}>{busy ? "Working…" : "Continue"}</button></div>
      {err && <div className="msg err">{err}</div>}
    </div>
  );
}

function Unlock({ address, onDone }) {
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true); setErr("");
    try { onDone(await unseal(pw), pw); } catch (e) { setErr(errText(e)); setBusy(false); }
  };
  return (
    <div className="card">
      <h2>Unlock your vault</h2>
      <div className="dim mono">{address}</div>
      <label>Password</label>
      <input type="password" autoFocus value={pw} onChange={(e) => setPw(e.target.value)} onKeyDown={(e) => e.key === "Enter" && go()} />
      <div className="row" style={{ marginTop: 14 }}><button className="primary" disabled={busy} onClick={go}>{busy ? "Unlocking…" : "Unlock"}</button></div>
      {err && <div className="msg err">{err}</div>}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------------------------------

function VaultWallet({ secrets, onLock, onForget }) {
  const agentRef = useRef(null);
  if (!agentRef.current) agentRef.current = makeAgent(secrets);
  const agent = agentRef.current;
  const [tab, setTab] = useState("vault");
  const [state, setState] = useState(null);
  const [note, setNote] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [progress, setProgress] = useState("");

  // what the vault holds, what is waiting at the receive address, the gas, the key
  const refresh = useCallback(async () => {
    try {
      const custom = JSON.parse(localStorage.getItem(customKey(agent.address)) || "[]");
      let listed = [];
      try { listed = await explorerTokens(agent.address); } catch { /* the base list and custom tokens still work */ }
      const all = new Map();
      for (const t of [...BASE, ...listed, ...custom]) if (!all.has(t.address.toLowerCase())) all.set(t.address.toLowerCase(), t);
      const tokens = [...all.values()];
      const [account, inVault, minFlyai, wallet, gasPriceHex] = await Promise.all([
        agent.vault.account(agent.address),
        agent.vault.balances(agent.address, tokens.map((t) => t.address)),
        agent.vault.minFlyaiForOthers(),
        Promise.all(tokens.map((t) => agent.balanceOf(t.address).catch(() => 0n))),
        agent.rpc.call("eth_gasPrice"),
      ]);
      const need = gasNeeds(BigInt(gasPriceHex));
      const gas = wallet[tokens.findIndex((t) => t.address === TOKENS.ETH)];
      const rows = tokens.map((t, i) => {
        const free = t.address === TOKENS.ETH ? (wallet[i] > need.reserve ? wallet[i] - need.reserve : 0n) : wallet[i];
        return { ...t, vault: inVault[t.address] ?? 0n, waiting: free };
      });
      const flyaiIn = rows.find((r) => r.address === TOKENS.FLYAI).vault;
      const journal = JSON.parse(agent.store.read("pending.json") || "{}");
      const pending = Object.entries(journal).find(([k, v]) => k.endsWith(":" + account.index) && v.key === account.key);
      const record = await agent.recordState();
      setState({ setUp: !/^0x0{64}$/.test(account.key), keyIndex: Number(account.index), recovery: account.recoveryAt, gas, rows, record,
        gasOk: gas >= need.one, gasOne: need.one,
        gateOpen: flyaiIn >= minFlyai, minFlyai, custom, pending: pending ? pending[1] : null });
    } catch (e) { setState((s) => ({ ...(s || {}), error: errText(e) })); }
  }, [agent]);
  useEffect(() => { refresh(); const t = setInterval(refresh, 20_000); return () => clearInterval(t); }, [refresh]);
  // the signing record: backed up to fly.ai before any signature leaves; a restored vault brings it back first
  const [backup, setBackup] = useState(null);   // null = checking, true/false
  useEffect(() => {
    let live = true;
    (async () => {
      const on = await backupAvailable(agent.address);
      if (!live) return;
      if (on) {
        agent.backup = flyaiBackup({ server: MINE });
        const st = await agent.recordState().catch(() => null);
        if (st && !st.canSign && st.why !== "no vault yet") await agent.restoreRecord().catch(() => {});
      }
      setBackup(on);
      refresh();
    })();
    return () => { live = false; };
  }, [agent, refresh]);

  const ask = (title, rows, run, warn) => setConfirm({ title, rows, run, warn });
  const doIt = async () => {
    const c = confirm; setConfirm({ ...c, busy: true });
    try {
      const r = await c.run();
      const hash = r && (r.hash || (r.hashes && r.hashes[r.hashes.length - 1]));
      setNote({ kind: "ok", text: c.title + ": done.", hash });
    } catch (e) { setNote({ kind: "err", text: errText(e) }); }
    setProgress(""); setConfirm(null);
    refresh();
  };

  if (!state) return <div className="card dim">Opening your vault…</div>;
  if (state.error && !state.rows) return <div className="card"><div className="msg err">{state.error}</div><button onClick={refresh}>Try again</button></div>;

  const tabs = [["vault", "Vault"], ["receive", "Receive"], ["send", "Send"], ["swap", "Convert"], ["activity", "Activity"], ["settings", "Settings"]];
  const ctx = { agent, state, ask, setProgress, refresh, backup };
  return (
    <>
      {!state.setUp ? <Activate {...ctx} /> : (
        <>
          <div className="tabs">{tabs.map(([k, l]) => <button key={k} className={tab === k ? "on" : ""} onClick={() => { setTab(k); setNote(null); }}>{l}</button>)}</div>
          {note && <div className={"msg " + note.kind} style={{ marginBottom: 14 }}>{note.text} {note.hash && <a href={txLink(note.hash)} target="_blank" rel="noreferrer">View transaction</a>}</div>}
          {state.record && !state.record.canSign && <RecordMissing {...ctx} />}
          {state.pending && (
            <div className="msg warn" style={{ marginBottom: 14 }}>A signed {state.pending.kind} is waiting{state.pending.sent ? " (sent, not mined)" : ""}. Send it again before anything else: a one-time key never signs two different things.
              <div style={{ marginTop: 8 }}><button onClick={() => ask("Send the waiting call again", [["Call", state.pending.kind]], () => agent.resendPending())}>Send again</button></div>
            </div>)}
          {tab === "vault" && <Balances {...ctx} onReceive={() => setTab("receive")} />}
          {tab === "receive" && <Receive {...ctx} />}
          {tab === "send" && <Send {...ctx} />}
          {tab === "swap" && <Convert {...ctx} />}
          {tab === "activity" && <Activity agent={agent} />}
          {tab === "settings" && <Settings agent={agent} secrets={secrets} onLock={onLock} onForget={onForget} backup={backup} refresh={refresh} />}
        </>)}
      {confirm && (
        <div className="modal">
          <div className="card">
            <h2>{confirm.title}</h2>
            <div className="kv">{confirm.rows.flatMap(([k, v]) => [<span key={k + ":k"}>{k}</span>, <span key={k + ":v"} className="mono">{v}</span>])}</div>
            {confirm.warn && <div className="msg warn">{confirm.warn}</div>}
            {confirm.busy && progress && <div className="msg ok">{progress}</div>}
            <div className="row" style={{ marginTop: 16 }}>
              <button className="primary" disabled={confirm.busy} onClick={doIt}>{confirm.busy ? "Working…" : "Confirm"}</button>
              <button disabled={confirm.busy} onClick={() => setConfirm(null)}>Cancel</button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

function AddressCard({ agent, title, children }) {
  return (
    <div className="card">
      <h2>{title}</h2>
      <div className="row between">
        <div className="mono grow">{agent.address}</div>
        <button onClick={() => navigator.clipboard.writeText(agent.address)}>Copy</button>
      </div>
      {children}
    </div>
  );
}

function Activate({ agent, state, ask }) {
  const ready = state.gas > 0n;
  return (
    <>
      <AddressCard agent={agent} title="Activate your vault">
        <p className="dim">Send a little ETH on Robinhood Chain to this address to pay for gas (0.001 ETH is plenty). Then activate: one transaction registers the first one-time key from your 24 words.</p>
        <div className="row between"><span className="dim">ETH for gas</span><span>{fmt(state.gas, 18)}</span></div>
      </AddressCard>
      <div className="row"><button className="primary" disabled={!ready} onClick={() => ask("Activate the vault", [["Key", "#1 of your 24 words"], ["Cost", "gas only"]], () => agent.setupVault())}>
        {ready ? "Activate the vault" : "Waiting for ETH…"}</button></div>
    </>
  );
}

function Balances({ agent, state, ask, setProgress, onReceive }) {
  const held = state.rows.filter((r) => r.vault > 0n || BASE.some((b) => b.address === r.address));
  const waiting = state.rows.filter((r) => r.waiting > 0n);
  const canProtect = (r) => same(r.address, TOKENS.FLYAI) || state.gateOpen;
  const protect = (list) => ask(list.length > 1 ? "Move everything into the vault" : `Move ${list[0].symbol} into the vault`,
    list.map((r) => [r.symbol, fmt(r.waiting, r.decimals)]),
    async () => {
      let last = null;
      for (const r of list) { setProgress(`Moving ${r.symbol}…`); last = await agent.deposit(r.address, r.waiting); }
      return last;
    });
  const ready = waiting.filter(canProtect);
  return (
    <>
      <div className="card">
        <div className="row between">
          <h2 style={{ margin: 0 }}>In your vault</h2>
          <span className="pill small">post-quantum · key #{state.keyIndex + 1}</span>
        </div>
        <div className="list" style={{ marginTop: 10 }}>{held.map((r) => (
          <div key={r.address}>
            <div className="tok">{r.icon ? <img src={r.icon} alt="" /> : <span className="dot" />}<div><div>{r.symbol}</div><div className="dim small">{r.name}</div></div></div>
            <div>{fmt(r.vault, r.decimals)}</div>
          </div>))}
        </div>
        {!state.gateOpen && <p className="dim small">Only FLYAI can go in until the vault holds {fmt(state.minFlyai, 18)} FLYAI; then ETH and any other token can too.</p>}
      </div>
      {waiting.length > 0 ? (
        <div className="card">
          <h2>Arrived, not protected yet</h2>
          <div className="list">{waiting.map((r) => (
            <div key={r.address}>
              <span>{r.symbol}</span>
              <div className="row">
                <span>{fmt(r.waiting, r.decimals)}</span>
                {canProtect(r) ? <button onClick={() => protect([r])}>Protect</button> : <span className="dim small">needs FLYAI in the vault first</span>}
              </div>
            </div>))}
          </div>
          {ready.length > 1 && <div className="row" style={{ marginTop: 10 }}><button className="primary" onClick={() => protect(ready)}>Protect all</button></div>}
        </div>
      ) : (
        <div className="card dim">Nothing waiting. <a href="#" onClick={(e) => { e.preventDefault(); onReceive(); }}>Receive</a> to add funds.</div>
      )}
      <div className="card dim small">Gas: {fmt(state.gas, 18)} ETH outside the vault pays for transactions{!state.gasOk ? ". Too low for a withdrawal: send a little ETH to your address." : "."}</div>
    </>
  );
}

function Receive({ agent, state, refresh }) {
  const [addr, setAddr] = useState("");
  const [err, setErr] = useState("");
  const add = async () => {
    setErr("");
    try {
      if (!isAddr(addr)) throw new Error("paste a token contract address");
      const info = await agent.tokenInfo(addr.trim());
      const k = customKey(agent.address), list = JSON.parse(localStorage.getItem(k) || "[]");
      if (!list.some((t) => same(t.address, info.address))) list.push(info);
      localStorage.setItem(k, JSON.stringify(list));
      setAddr(""); refresh();
    } catch (e) { setErr(errText(e)); }
  };
  return (
    <>
      <AddressCard agent={agent} title="Receive">
        <p className="dim">Send tokens on Robinhood Chain to this address. They show up on the Vault tab, where one tap moves them into the vault.
          {!state.gateOpen && " Until the vault holds 200,000 FLYAI, only FLYAI can go in."}</p>
        <p className="dim small">Keep a little ETH here too: it pays the gas. <a href={addressLink(agent.address)} target="_blank" rel="noreferrer">See it on the explorer</a></p>
      </AddressCard>
      <div className="card">
        <h2>A token isn't showing?</h2>
        <div className="row"><input className="grow" value={addr} onChange={(e) => setAddr(e.target.value)} placeholder="0x… token contract" /><button onClick={add}>Add</button></div>
        {err && <div className="msg err">{err}</div>}
      </div>
    </>
  );
}

function TokenSelect({ rows, value, onChange, show = "vault" }) {
  return <select value={value} onChange={(e) => onChange(e.target.value)}>{rows.map((t) => <option key={t.address} value={t.address}>{t.symbol}{show ? ` (${fmt(t[show], t.decimals)})` : ""}</option>)}</select>;
}

function Send({ agent, state, ask }) {
  const inVault = state.rows.filter((r) => r.vault > 0n);
  const [token, setToken] = useState((inVault[0] || BASE[0]).address);
  const [amount, setAmount] = useState("");
  const [to, setTo] = useState("");
  if (!inVault.length) return <div className="card dim">The vault is empty: receive something first.</div>;
  const t = inVault.find((r) => same(r.address, token)) || inVault[0];
  return (
    <div className="card">
      <h2>Send from the vault</h2>
      {!state.gasOk && <div className="msg warn">Add a little ETH to your address for gas first (about {fmt(state.gasOne, 18)} ETH): a vault payment is checked on chain.</div>}
      <label>Token</label><TokenSelect rows={inVault} value={t.address} onChange={setToken} />
      <label>Amount</label>
      <div className="row"><input className="grow" value={amount} onChange={(e) => setAmount(e.target.value)} placeholder="0.0" />
        <button onClick={() => setAmount(plainAmount(t.vault, t.decimals))}>Max</button></div>
      <label>To address</label><input value={to} onChange={(e) => setTo(e.target.value)} placeholder="0x…" />
      <div className="row" style={{ marginTop: 14 }}>
        <button className="primary" disabled={!amount || !isAddr(to) || !state.gasOk || !state.record?.canSign} onClick={() => ask("Send", [["Amount", `${amount} ${t.symbol}`], ["To", to.trim()], ["Signed with", `one-time key #${state.keyIndex + 1}`]],
          () => agent.pay(t.address, amount, to.trim()))}>Review</button>
      </div>
      <p className="dim small">Paid straight from the vault: your key sends it, and a post-quantum one-time signature authorizes it.</p>
    </div>
  );
}

function Convert({ agent, state, ask, setProgress }) {
  const inVault = state.rows.filter((r) => r.vault > 0n);
  const [from, setFrom] = useState((inVault[0] || BASE[0]).address);
  const [to, setTo] = useState(TOKENS.USDG);
  const [amount, setAmount] = useState("");
  const [quote, setQuote] = useState(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => { setQuote(null); }, [from, to, amount]);
  if (!inVault.length) return <div className="card dim">The vault is empty: receive something first.</div>;
  const f = inVault.find((r) => same(r.address, from)) || inVault[0];
  const sym = (a) => (state.rows.find((r) => same(r.address, a)) || { symbol: short(a) }).symbol;
  const backIn = same(to, TOKENS.FLYAI) || state.gateOpen;
  const getQuote = async () => {
    setErr(""); setBusy(true);
    try {
      if (same(f.address, to)) throw new Error("pick two different tokens");
      setQuote(await agent.quoteSwap(f.address, to, amount));
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  // out of the vault, swap, back in: one confirm, three steps
  const run = async () => {
    setProgress("1/3 Taking it out of the vault…");
    await agent.withdraw(f.address, amount);
    setProgress("2/3 Swapping…");
    const before = await agent.balanceOf(to);
    let s;
    try { s = await agent.swap(f.address, to, amount, { quoted: quote }); } catch (e) {
      // the swap didn't happen: what left the vault goes straight back in (it uses no one-time key)
      setProgress("The swap failed: putting it back in the vault…");
      await agent.deposit(f.address, amount);
      throw new Error(`${errText(e)} Your ${f.symbol} is back in the vault.`);
    }
    const got = (await agent.balanceOf(to)) - before;
    if (!backIn || got <= 0n) return s;
    setProgress("3/3 Putting it back in the vault…");
    await agent.deposit(to, got);
    return s;
  };
  return (
    <div className="card">
      <h2>Convert inside the vault</h2>
      {!state.gasOk && <div className="msg warn">Add a little ETH to your address for gas first (about {fmt(state.gasOne, 18)} ETH).</div>}
      <label>From</label><TokenSelect rows={inVault} value={f.address} onChange={setFrom} />
      <label>Amount</label>
      <div className="row"><input className="grow" value={amount} onChange={(e) => setAmount(e.target.value)} placeholder="0.0" />
        <button onClick={() => setAmount(plainAmount(f.vault, f.decimals))}>Max</button></div>
      <label>To</label><TokenSelect rows={state.rows} value={to} onChange={setTo} show={null} />
      <div className="row" style={{ marginTop: 14 }}>
        <button disabled={!amount || busy} onClick={getQuote}>{busy ? "Quoting…" : "Get a quote"}</button>
        {quote && <button className="primary" disabled={!state.gasOk || !state.record?.canSign} onClick={() => ask("Convert", [["Pay", `${amount} ${f.symbol}`], ["Get about", `${quote.amountOutText} ${sym(to)}`], ["Steps", backIn ? "out of the vault, swap, back in" : "out of the vault, swap"], ["Signed with", `one-time key #${state.keyIndex + 1}`]],
          run, backIn ? null : `The vault takes ${sym(to)} only once it holds 200,000 FLYAI, so it will wait on the Vault tab, not protected.`)}>Review</button>}
      </div>
      {quote && <div className="msg ok">You get about {quote.amountOutText} {sym(to)}.</div>}
      {err && <div className="msg err">{err}</div>}
      <p className="dim small">The tokens leave the vault (one one-time key), are swapped through Relay with every transaction checked first, and the result goes straight back in.</p>
    </div>
  );
}

function Activity({ agent }) {
  const [list, setList] = useState(null);
  const [err, setErr] = useState("");
  useEffect(() => { activity(agent.address).then(setList).catch((e) => setErr(errText(e))); }, [agent]);
  return (
    <div className="card">
      <h2>Activity</h2>
      {err ? <div className="msg err">{err}</div> : !list ? <div className="dim">Loading…</div> : !list.length ? <div className="dim">No transactions yet.</div> : (
        <div className="list">{list.map((t) => (
          <div key={t.hash}>
            <div><div>{t.method}{!t.ok && <span style={{ color: "var(--bad)" }}> (failed)</span>}</div><div className="dim small">{t.out ? "to" : "from"} {t.other.startsWith("0x") ? short(t.other) : t.other} · {new Date(t.time).toLocaleString()}</div></div>
            <a href={txLink(t.hash)} target="_blank" rel="noreferrer" className="small">{short(t.hash)}</a>
          </div>))}
        </div>)}
      <p className="dim small"><a href={addressLink(agent.address)} target="_blank" rel="noreferrer">All of it on the explorer</a></p>
    </div>
  );
}

// A restored vault: this browser can't tell whether the current one-time key already signed something on another
// device that was never mined (ERC-8553, "Lost signer state"). Until it knows, it won't sign.
function RecordMissing({ agent, state, ask, refresh, backup }) {
  const [text, setText] = useState("");
  const [err, setErr] = useState("");
  const [sure, setSure] = useState(false);
  const [newWords, setNewWords] = useState(null);
  const load = async (f) => { setErr(""); try { await f(); refresh(); } catch (e) { setErr(errText(e)); } };
  return (
    <div className="card" style={{ borderColor: "var(--warn)" }}>
      <h2>This browser doesn't know key #{state.keyIndex + 1} yet</h2>
      <p className="dim">Another device with your 24 words may already have signed something with it that never reached the chain. Signing something else with the same key could let someone forge a third, so this browser won't sign until it knows.</p>
      <div className="row">
        {backup && <button className="primary" onClick={() => load(() => agent.restoreRecord())}>Restore from the fly.ai backup</button>}
      </div>
      <label>Or paste a signing record (from Settings on the other device)</label>
      <textarea value={text} onChange={(e) => setText(e.target.value)} placeholder="fqj1.…" />
      <div className="row" style={{ marginTop: 8 }}><button disabled={!text.trim()} onClick={() => load(async () => agent.importRecord(text.trim()))}>Load it</button></div>
      <label className="row" style={{ color: "var(--text)", marginTop: 14 }}><input type="checkbox" style={{ width: "auto" }} checked={sure} onChange={(e) => setSure(e.target.checked)} />
        I'm sure no other device signed anything with this vault that wasn't sent</label>
      <div className="row" style={{ marginTop: 8 }}>
        <button disabled={!sure} onClick={() => load(() => agent.trustCurrentKey())}>Trust key #{state.keyIndex + 1}</button>
        <button className="danger" onClick={() => ask("Start a recovery", [["New key", "a new set of 24 words"], ["Takes effect", "after 30 days"]],
          async () => { const r = await agent.startRecovery({ save: false }); setNewWords(r.newPhrase); return r; },
          "Write down the new 24 words shown after this: they replace the old ones when the recovery finishes.")}>Start a recovery instead</button>
      </div>
      {newWords && (
        <div style={{ marginTop: 14 }}>
          <div className="msg warn">Recovery started. These are your NEW 24 words: write them down now. In 30 days they replace the old ones (any payment signed with the old words before then cancels the recovery).</div>
          <div style={{ marginTop: 10 }}><Words phrase={newWords} /></div>
        </div>)}
      {err && <div className="msg err">{err}</div>}
    </div>
  );
}

function Settings({ agent, secrets, onLock, onForget, backup, refresh }) {
  const [pw, setPw] = useState("");
  const [shown, setShown] = useState(null);
  const [err, setErr] = useState("");
  const [sure, setSure] = useState(false);
  const [recordText, setRecordText] = useState("");
  const reveal = async () => { setErr(""); try { setShown(await unseal(pw)); setPw(""); } catch (e) { setErr(errText(e)); } };
  return (
    <>
      <div className="card">
        <h2>Back up</h2>
        <p className="dim small">Enter your password to see the vault's key and 24 words. Keep both: you need both to take tokens out. Anyone who sees both can take everything.</p>
        {!shown ? (
          <div className="row"><input className="grow" type="password" value={pw} onChange={(e) => setPw(e.target.value)} placeholder="password" /><button onClick={reveal}>Show</button></div>
        ) : (
          <>
            <label>Key</label><div className="mono">{shown.privateKey}</div>
            <label>24 words</label><Words phrase={shown.phrase} />
            <div className="row" style={{ marginTop: 12 }}><button onClick={() => setShown(null)}>Hide</button></div>
          </>)}
        {err && <div className="msg err">{err}</div>}
      </div>
      <div className="card">
        <h2>Signing record</h2>
        <p className="dim small">What this browser has signed with your one-time keys, sealed with your 24 words. Another device needs it to sign safely after a restore.
          {backup === null ? " Checking the backup…" : backup ? " It's backed up to fly.ai automatically before every payment (fly.ai can't read it)." : " Automatic backup isn't available right now: copy it after each payment and keep it with your 24 words."}</p>
        {!recordText ? <button onClick={() => { try { setRecordText(agent.exportRecord()); } catch (e) { setErr(errText(e)); } }}>Show my signing record</button> : (
          <>
            <textarea readOnly value={recordText} onFocus={(e) => e.target.select()} />
            <div className="row" style={{ marginTop: 8 }}>
              <button onClick={() => navigator.clipboard.writeText(recordText)}>Copy</button>
              <button onClick={() => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([recordText], { type: "text/plain" })); a.download = `vault-record-${agent.address.slice(2, 8)}.txt`; a.click(); }}>Download</button>
              <button onClick={() => setRecordText("")}>Hide</button>
            </div>
          </>)}
      </div>
      <div className="card">
        <h2>This browser</h2>
        <div className="row">
          <button onClick={onLock}>Lock</button>
          {!sure ? <button className="danger" onClick={() => setSure(true)}>Remove the vault from this browser</button> :
            <button className="danger" onClick={onForget}>Yes, remove it (I have the key and words backed up)</button>}
        </div>
        <p className="dim small">Your address: <span className="mono">{agent.address}</span>. RPC: {agent.rpc.url}. Open with <span className="mono">?rpc=…</span> to use another one (a local fork, say).</p>
      </div>
    </>
  );
}
