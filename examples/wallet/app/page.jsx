"use client";
// A Quantum Account wallet for Robinhood Chain on flyai-agent-log. Your account IS the wallet: a contract of your own at
// an address known before it exists, holding ETH, any token and NFTs directly. Every transaction from it (a payment,
// an NFT, a swap) needs this browser's key AND a post-quantum one-time signature from your 24 words, in one go.
//
// The browser's key (the "signer") only signs and pays gas; the account holds everything. Keys and words stay in this
// browser, encrypted with your password.
import { useCallback, useEffect, useRef, useState } from "react";
import { Agent, addressOf, flyaiBackup, localStorageStore } from "flyai-agent-log/agent-core";
import { FACTORY, call } from "flyai-agent-log/account";
import { TOKENS, Vault, newPhrase, phraseValid } from "flyai-agent-log/vault";
import { forget, saved, seal, unseal } from "../lib/keystore.js";
import { activity, addressLink, nfts as explorerNfts, tokens as explorerTokens, txLink } from "../lib/explorer.js";

const DEFAULT_RPC = "https://rpc.mainnet.chain.robinhood.com";
// fly.ai's server keeps the sealed signing record (sealed with the 24 words before it leaves this browser)
const MINE = "https://flyai-mine.fly.dev";
const param = (k) => (typeof window !== "undefined" && new URLSearchParams(location.search).get(k)) || null;
async function backupAvailable(owner) {
  if (param("nobackup")) return false;               // tests against a fork: don't write test records to fly.ai
  try {
    const r = await fetch(`${MINE}/api/vault/record/${owner.toLowerCase()}`);
    if (r.ok) return true;
    return r.status === 404 && /no record stored/.test((await r.json()).error || "");
  } catch { return false; }
}
const rpcUrl = () => param("rpc") || DEFAULT_RPC;
const factoryAddr = () => param("factory") || FACTORY;
const short = (a) => (a ? a.slice(0, 6) + "…" + a.slice(-4) : "");
const isAddr = (a) => /^0x[0-9a-fA-F]{40}$/.test(String(a || "").trim());
const same = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
const BASE = [
  { address: TOKENS.ETH, symbol: "ETH", name: "Ether", decimals: 18 },
  { address: TOKENS.FLYAI, symbol: "FLYAI", name: "fly.ai", decimals: 18 },
  { address: TOKENS.USDG, symbol: "USDG", name: "Global Dollar", decimals: 6 },
  { address: TOKENS.NVDA, symbol: "NVDA", name: "NVIDIA", decimals: 18 },
];
// Gas: one account transaction checks a one-time signature on chain (~280,000 gas plus its calls); the signer offers
// up to twice the gas price. Say "low" below what one costs, and suggest a top-up of 20 of them.
const EXECUTE_GAS = 600_000n;
const gasNeeds = (gasPrice) => ({ one: EXECUTE_GAS * gasPrice * 2n, topUp: EXECUTE_GAS * gasPrice * 2n * 20n });
const customKey = (a) => `flyai-wallet:${a.toLowerCase()}:custom-tokens`;
const fmt = (n, d) => {
  const s = BigInt(n).toString().padStart(d + 1, "0"), w = s.slice(0, s.length - d), f = s.slice(s.length - d).replace(/0+$/, "").slice(0, 6);
  return Number(w).toLocaleString("en-US") + (f ? "." + f : "");
};
const plainAmount = (n, d) => fmt(n, d).replace(/,/g, "");
const errText = (e) => (e && e.code === "no-record"
  ? "This browser has no record of that key yet: another device with your 24 words may have signed with it. Load the signing record from your other device in Settings (or the fly.ai backup restores it on its own)."
  : String((e && e.message) || e).replace(/^Error: /, "").slice(0, 300));

function makeAgent(secrets) {
  return new Agent({ privateKey: secrets.privateKey, phrase: secrets.phrase, rpc: rpcUrl(), account: { factory: factoryAddr() },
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
        <div className="brand">fly<span>.</span>ai Quantum Account</div>
        <span className="pill small">Robinhood Chain{rpcUrl() !== DEFAULT_RPC ? " (custom RPC)" : ""}</span>
      </div>
      {!factoryAddr() ? (
        <div className="card"><h2>Not live yet</h2><p className="dim">Quantum Accounts aren't deployed on Robinhood Chain yet. Open with <span className="mono">?factory=0x…</span> to try one on a test network.</p></div>
      ) : !box ? <Onboard onDone={unlocked} /> : !secrets ? <Unlock address={box.address} onDone={unlocked} /> :
        <AccountWallet secrets={secrets} onLock={lock} onForget={() => { forget(); lock(); setBox(null); }} />}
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
      if (!/^(0x)?[0-9a-fA-F]{64}$/.test(k)) throw new Error("the key is 64 hex characters");
      if (!k.startsWith("0x")) k = "0x" + k;
      const p = words.trim().toLowerCase().split(/\s+/).join(" ");
      if (!phraseValid(p)) throw new Error("that isn't 24 valid words (a word mistyped?)");
      const probe = makeAgent({ address: addressOf(k), privateKey: k, phrase: p });
      await probe.ready();
      const a = await probe.accounts.state(probe.vault.vault);
      if (a.exists && !(await probe.accounts.phraseMatches(p, probe.address))) throw new Error("these 24 words aren't the ones behind this account");
      await finish(k, p);
    } catch (e) { setErr(errText(e)); setBusy(false); }
  };

  if (step === 2 && made) {
    return (
      <div className="card">
        <h2>Your 24 words</h2>
        <p className="dim">These are your account's post-quantum key. Every transaction needs them AND this browser's key: without them nobody can move anything, not even someone who breaks the key.</p>
        <Words phrase={made.phrase} />
        <div className="msg warn">Write them down, offline. You'll also find them, and the key, in Settings.</div>
        <label className="row" style={{ color: "var(--text)" }}><input type="checkbox" style={{ width: "auto" }} checked={wrote} onChange={(e) => setWrote(e.target.checked)} /> I wrote them down</label>
        <div className="row" style={{ marginTop: 10 }}>
          <button className="primary" disabled={!wrote || busy} onClick={() => finish(made.privateKey, made.phrase).catch((e) => { setErr(errText(e)); setBusy(false); })}>{busy ? "Encrypting…" : "Create my account"}</button>
        </div>
        {err && <div className="msg err">{err}</div>}
      </div>
    );
  }
  return (
    <div className="card">
      <h2>A post-quantum wallet</h2>
      <p className="dim">Your own Quantum Account on Robinhood Chain: it holds ETH, tokens and NFTs, and every transaction from it needs two keys: this browser's key AND a post-quantum one-time signature from 24 words.</p>
      <div className="tabs">
        <button className={mode === "new" ? "on" : ""} onClick={() => setMode("new")}>Create an account</button>
        <button className={mode === "restore" ? "on" : ""} onClick={() => setMode("restore")}>Restore an account</button>
      </div>
      {mode === "restore" && (
        <>
          <label>The signer's key (private key)</label>
          <input type="password" value={key} onChange={(e) => setKey(e.target.value)} placeholder="0x…" autoComplete="off" />
          <label>The 24 words</label>
          <textarea value={words} onChange={(e) => setWords(e.target.value)} placeholder="word1 word2 …" />
        </>)}
      <label>Password (unlocks it in this browser)</label>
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
      <h2>Unlock</h2>
      <div className="dim mono">{address}</div>
      <label>Password</label>
      <input type="password" autoFocus value={pw} onChange={(e) => setPw(e.target.value)} onKeyDown={(e) => e.key === "Enter" && go()} />
      <div className="row" style={{ marginTop: 14 }}><button className="primary" disabled={busy} onClick={go}>{busy ? "Unlocking…" : "Unlock"}</button></div>
      {err && <div className="msg err">{err}</div>}
    </div>
  );
}


// ---------------------------------------------------------------------------------------------------------------------

function AccountWallet({ secrets, onLock, onForget }) {
  const agentRef = useRef(null);
  if (!agentRef.current) agentRef.current = makeAgent(secrets);
  const agent = agentRef.current;
  const [tab, setTab] = useState("home");
  const [state, setState] = useState(null);
  const [nftList, setNftList] = useState(null);
  const [note, setNote] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [progress, setProgress] = useState("");
  const [backup, setBackup] = useState(null);

  const refresh = useCallback(async () => {
    try {
      await agent.ready();
      const at = agent.vault.vault;
      const custom = JSON.parse(localStorage.getItem(customKey(agent.address)) || "[]");
      let listed = [];
      try { listed = await explorerTokens(at); } catch { /* the base list and custom tokens still work */ }
      const all = new Map();
      for (const t of [...BASE, ...listed, ...custom]) if (!all.has(t.address.toLowerCase())) all.set(t.address.toLowerCase(), t);
      const tokens = [...all.values()];
      const [acct, held, signerEth, gasPriceHex] = await Promise.all([
        agent.accounts.state(at),
        Promise.all(tokens.map((t) => agent.balanceOf(t.address, at).catch(() => 0n))),
        agent.ethBalance(),
        agent.rpc.call("eth_gasPrice"),
      ]);
      const need = gasNeeds(BigInt(gasPriceHex));
      const rows = tokens.map((t, i) => ({ ...t, balance: held[i] }));
      // what the shared vault still holds for this wallet (from before accounts): offered to move over
      let oldVault = [];
      try {
        const v = new Vault({ rpc: rpcUrl() }), va = await v.account(agent.address);
        if (!/^0x0{64}$/.test(va.key)) {
          const vb = await v.balances(agent.address);
          oldVault = BASE.map((t) => ({ ...t, balance: vb[t.address] ?? 0n })).filter((t) => t.balance > 0n);
        }
      } catch { /* no vault */ }
      const record = acct.exists ? await agent.recordState() : null;
      const journal = JSON.parse(agent.store.read("pending.json") || "{}");
      const pending = acct.exists ? Object.entries(journal).find(([k, v]) => k.startsWith(at.toLowerCase() + ":") && k.endsWith(":" + acct.index) && v.key === acct.key) : null;
      setState({ at, exists: acct.exists, keyIndex: Number(acct.index), rows, custom, signerEth, gasOk: signerEth >= need.one, gasOne: need.one,
        gasTopUp: need.topUp, oldVault, record, pending: pending ? pending[1] : null });
    } catch (e) { setState((s) => ({ ...(s || {}), error: errText(e) })); }
  }, [agent]);
  useEffect(() => { refresh(); const t = setInterval(refresh, 20_000); return () => clearInterval(t); }, [refresh]);
  useEffect(() => { agent.ready().then(() => explorerNfts(agent.vault.vault)).then(setNftList).catch(() => setNftList([])); }, [agent]);
  // the signing record: backed up to fly.ai before any signature leaves; a restored account brings it back first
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
    } catch (e) { setNote({ kind: "err", text: errText(e), hash: e.hash }); }
    setProgress(""); setConfirm(null);
    refresh();
  };

  if (!state) return <div className="card dim">Opening your account…</div>;
  if (state.error && !state.rows) return <div className="card"><div className="msg err">{state.error}</div><button onClick={refresh}>Try again</button></div>;

  const tabs = [["home", "Account"], ["receive", "Receive"], ["send", "Send"], ["nfts", "NFTs"], ["swap", "Convert"], ["activity", "Activity"], ["settings", "Settings"]];
  const ctx = { agent, state, ask, setProgress, refresh, backup };
  return (
    <>
      {!state.exists ? <Activate {...ctx} /> : (
        <>
          <div className="tabs">{tabs.map(([k, l]) => <button key={k} className={tab === k ? "on" : ""} onClick={() => { setTab(k); setNote(null); }}>{l}</button>)}</div>
          {note && <div className={"msg " + note.kind} style={{ marginBottom: 14 }}>{note.text} {note.hash && <a href={txLink(note.hash)} target="_blank" rel="noreferrer">View transaction</a>}</div>}
          {state.record && !state.record.canSign && <RecordMissing {...ctx} />}
          {state.pending && (
            <div className="msg warn" style={{ marginBottom: 14 }}>A signed transaction is waiting{state.pending.sent ? " (sent, not mined)" : ""}. Send it again before anything else: a one-time key never signs two different things.
              <div style={{ marginTop: 8 }}><button onClick={() => ask("Send the waiting transaction again", [["Signed with", `key #${state.keyIndex + 1}`]], () => agent.resendPending())}>Send again</button></div>
            </div>)}
          {tab === "home" && <Home {...ctx} onReceive={() => setTab("receive")} />}
          {tab === "receive" && <Receive {...ctx} />}
          {tab === "send" && <Send {...ctx} />}
          {tab === "nfts" && <Nfts {...ctx} list={nftList} />}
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

function AddressCard({ title, address, children }) {
  return (
    <div className="card">
      <h2>{title}</h2>
      <div className="row between">
        <div className="mono grow">{address}</div>
        <button onClick={() => navigator.clipboard.writeText(address)}>Copy</button>
      </div>
      {children}
    </div>
  );
}

function GasCard({ agent, state, ask }) {
  const can = state.exists && state.rows.find((r) => r.address === TOKENS.ETH)?.balance >= state.gasTopUp;
  return (
    <div className="card dim small">
      Gas: the signer <span className="mono">{short(agent.address)}</span> has {fmt(state.signerEth, 18)} ETH to pay for transactions.
      {!state.gasOk && " That's too low for the next one: send it a little ETH."}
      {can && state.signerEth < state.gasTopUp && (
        <div style={{ marginTop: 8 }}><button onClick={() => ask("Top up the signer's gas", [["From", "your account"], ["Amount", `${fmt(state.gasTopUp, 18)} ETH`], ["To", short(agent.address)]],
          () => agent.execute([call.eth(agent.address, state.gasTopUp)], { label: "gas" }))}>Top up gas from the account</button></div>)}
    </div>
  );
}

function Activate({ agent, state, ask }) {
  const ready = state.gasOk;
  return (
    <>
      <AddressCard title="Your Quantum Account" address={state.at}>
        <p className="dim">This is your account's address. It exists already in all but name: you can send ETH, tokens and NFTs to it now, and they'll be waiting.</p>
      </AddressCard>
      <AddressCard title="1. Add gas to the signer" address={agent.address}>
        <p className="dim">This browser's key signs and pays the gas. Send it a little ETH on Robinhood Chain (0.001 ETH is plenty for many transactions).</p>
        <div className="row between"><span className="dim">Signer's ETH</span><span>{fmt(state.signerEth, 18)}</span></div>
      </AddressCard>
      <div className="card">
        <h2>2. Activate</h2>
        <p className="dim">One transaction creates the account with the first one-time key from your 24 words.</p>
        <button className="primary" disabled={!ready} onClick={() => ask("Activate the account", [["Account", short(state.at)], ["Key", "#1 of your 24 words"], ["Cost", "gas only"]], () => agent.setupVault())}>
          {ready ? "Activate my account" : "Waiting for gas…"}</button>
      </div>
    </>
  );
}

function Home({ agent, state, ask, onReceive }) {
  const held = state.rows.filter((r) => r.balance > 0n || BASE.some((b) => b.address === r.address));
  return (
    <>
      <div className="card">
        <div className="row between">
          <h2 style={{ margin: 0 }}>Your account</h2>
          <span className="pill small">post-quantum · key #{state.keyIndex + 1}</span>
        </div>
        <div className="mono dim small" style={{ marginTop: 6 }}>{state.at}</div>
        <div className="list" style={{ marginTop: 10 }}>{held.map((r) => (
          <div key={r.address}>
            <div className="tok">{r.icon ? <img src={r.icon} alt="" /> : <span className="dot" />}<div><div>{r.symbol}</div><div className="dim small">{r.name}</div></div></div>
            <div>{fmt(r.balance, r.decimals)}</div>
          </div>))}
        </div>
        <p className="dim small">Nothing leaves without your 24 words: every transaction is signed with a one-time post-quantum key. <a href="#" onClick={(e) => { e.preventDefault(); onReceive(); }}>Receive</a></p>
      </div>
      {state.oldVault.length > 0 && (
        <div className="card">
          <h2>In the old Quantum Vault</h2>
          <div className="list">{state.oldVault.map((t) => <div key={t.address}><span>{t.symbol}</span><span>{fmt(t.balance, t.decimals)}</span></div>)}</div>
          <div className="row" style={{ marginTop: 10 }}>
            <button className="primary" onClick={() => ask("Move it into my account", state.oldVault.map((t) => [t.symbol, fmt(t.balance, t.decimals)]),
              () => agent.moveFromVault(state.oldVault.map((t) => [t.address, t.balance])))}>Move it into my account</button>
          </div>
          <p className="dim small">One vault withdrawal, signed with the vault's next one-time key, straight to your account.</p>
        </div>)}
      <GasCard agent={agent} state={state} ask={ask} />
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
      <AddressCard title="Receive" address={state.at}>
        <p className="dim">Send ETH, any token or NFTs on Robinhood Chain to this address. They're in your account the moment they arrive: protected, nothing else to do.</p>
        <p className="dim small"><a href={addressLink(state.at)} target="_blank" rel="noreferrer">See it on the explorer</a></p>
      </AddressCard>
      <div className="card">
        <h2>A token isn't showing?</h2>
        <div className="row"><input className="grow" value={addr} onChange={(e) => setAddr(e.target.value)} placeholder="0x… token contract" /><button onClick={add}>Add</button></div>
        {err && <div className="msg err">{err}</div>}
      </div>
    </>
  );
}

function TokenSelect({ rows, value, onChange, show = true }) {
  return <select value={value} onChange={(e) => onChange(e.target.value)}>{rows.map((t) => <option key={t.address} value={t.address}>{t.symbol}{show ? ` (${fmt(t.balance, t.decimals)})` : ""}</option>)}</select>;
}

const blocked = (state) => (!state.gasOk ? "Add a little ETH to the signer for gas first." : !state.record?.canSign ? "This browser doesn't know your current key yet (see above)." : null);

function Send({ agent, state, ask }) {
  const have = state.rows.filter((r) => r.balance > 0n);
  const [token, setToken] = useState((have[0] || BASE[0]).address);
  const [amount, setAmount] = useState("");
  const [to, setTo] = useState("");
  if (!have.length) return <div className="card dim">The account is empty: receive something first.</div>;
  const t = have.find((r) => same(r.address, token)) || have[0];
  const why = blocked(state);
  return (
    <div className="card">
      <h2>Send</h2>
      {why && <div className="msg warn">{why}</div>}
      <label>Token</label><TokenSelect rows={have} value={t.address} onChange={setToken} />
      <label>Amount</label>
      <div className="row"><input className="grow" value={amount} onChange={(e) => setAmount(e.target.value)} placeholder="0.0" />
        <button onClick={() => setAmount(plainAmount(t.balance, t.decimals))}>Max</button></div>
      <label>To address</label><input value={to} onChange={(e) => setTo(e.target.value)} placeholder="0x…" />
      <div className="row" style={{ marginTop: 14 }}>
        <button className="primary" disabled={!amount || !isAddr(to) || !!why} onClick={() => ask("Send", [["Amount", `${amount} ${t.symbol}`], ["To", to.trim()], ["Signed with", `one-time key #${state.keyIndex + 1}`]],
          () => agent.pay(t.address, amount, to.trim()))}>Review</button>
      </div>
    </div>
  );
}

function Nfts({ agent, state, ask, list }) {
  const [pick, setPick] = useState(null);
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("1");
  const why = blocked(state);
  if (!list) return <div className="card dim">Loading…</div>;
  if (!list.length) return <div className="card dim">No NFTs in your account yet. Send them to your account's address (Receive).</div>;
  return (
    <div className="card">
      <h2>NFTs</h2>
      <div className="grid">{list.map((n) => (
        <div key={n.collection + n.id} className="nft" onClick={() => { setPick(n); setTo(""); setAmount("1"); }}>
          {n.image ? <img src={n.image} alt="" loading="lazy" /> : <div className="ph" />}
          <div>{n.title || `${n.name} #${n.id}`}<div className="dim small">{n.standard}{n.standard === "ERC-1155" ? ` · ${n.amount}` : ""}</div></div>
        </div>))}
      </div>
      {pick && (
        <div style={{ marginTop: 16 }}>
          <h2>Send {pick.title || `${pick.name} #${pick.id}`}</h2>
          {why && <div className="msg warn">{why}</div>}
          <label>To address</label><input value={to} onChange={(e) => setTo(e.target.value)} placeholder="0x…" />
          {pick.standard === "ERC-1155" && (<><label>Amount</label><input value={amount} onChange={(e) => setAmount(e.target.value)} /></>)}
          <div className="row" style={{ marginTop: 12 }}>
            <button className="primary" disabled={!isAddr(to) || !!why} onClick={() => ask("Send NFT", [["NFT", `${pick.name} #${pick.id}`], ["To", to.trim()], ["Signed with", `one-time key #${state.keyIndex + 1}`]],
              () => agent.sendNft(pick.collection, pick.id, to.trim(), BigInt(amount || "1")))}>Review</button>
            <button onClick={() => setPick(null)}>Close</button>
          </div>
        </div>)}
    </div>
  );
}

function Convert({ agent, state, ask }) {
  const have = state.rows.filter((r) => r.balance > 0n);
  const [from, setFrom] = useState((have[0] || BASE[0]).address);
  const [to, setTo] = useState(TOKENS.USDG);
  const [amount, setAmount] = useState("");
  const [quote, setQuote] = useState(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => { setQuote(null); }, [from, to, amount]);
  if (!have.length) return <div className="card dim">The account is empty: receive something first.</div>;
  const f = have.find((r) => same(r.address, from)) || have[0];
  const sym = (a) => (state.rows.find((r) => same(r.address, a)) || { symbol: short(a) }).symbol;
  const why = blocked(state);
  const getQuote = async () => {
    setErr(""); setBusy(true);
    try {
      if (same(f.address, to)) throw new Error("pick two different tokens");
      setQuote(await agent.quoteSwap(f.address, to, amount));
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  return (
    <div className="card">
      <h2>Convert</h2>
      {why && <div className="msg warn">{why}</div>}
      <label>From</label><TokenSelect rows={have} value={f.address} onChange={setFrom} />
      <label>Amount</label>
      <div className="row"><input className="grow" value={amount} onChange={(e) => setAmount(e.target.value)} placeholder="0.0" />
        <button onClick={() => setAmount(plainAmount(f.balance, f.decimals))}>Max</button></div>
      <label>To</label><TokenSelect rows={state.rows} value={to} onChange={setTo} show={false} />
      <div className="row" style={{ marginTop: 14 }}>
        <button disabled={!amount || busy} onClick={getQuote}>{busy ? "Quoting…" : "Get a quote"}</button>
        {quote && <button className="primary" disabled={!!why} onClick={() => ask("Convert", [["Pay", `${amount} ${f.symbol}`], ["Get about", `${quote.amountOutText} ${sym(to)}`], ["Route", "Relay, in one transaction"], ["Signed with", `one-time key #${state.keyIndex + 1}`]],
          () => agent.swap(f.address, to, amount, { quoted: quote }))}>Review</button>}
      </div>
      {quote && <div className="msg ok">You get about {quote.amountOutText} {sym(to)}.</div>}
      {err && <div className="msg err">{err}</div>}
      <p className="dim small">The whole swap runs from your account in one transaction (approve and swap together), checked first: only Relay's contracts, and only what you pay approved. If it fails, nothing moves; that one-time key is used up.</p>
    </div>
  );
}

function Activity({ agent }) {
  const [list, setList] = useState(null);
  const [err, setErr] = useState("");
  useEffect(() => { agent.ready().then(() => activity(agent.vault.vault)).then(setList).catch((e) => setErr(errText(e))); }, [agent]);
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
      <p className="dim small"><a href={addressLink(agent.vault.vault)} target="_blank" rel="noreferrer">All of it on the explorer</a></p>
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
      <p className="dim">Restoring a record brings back a transaction another device signed, so it can be sent again from here. It can't by itself let this browser sign something new: a backup can't prove it's the latest one.</p>
      <div className="row">
        {backup && <button className="primary" onClick={() => load(() => agent.restoreRecord())}>Restore from the fly.ai backup</button>}
      </div>
      <label>Or paste a signing record (from Settings on the other device)</label>
      <textarea value={text} onChange={(e) => setText(e.target.value)} placeholder="fqj1.…" />
      <div className="row" style={{ marginTop: 8 }}><button disabled={!text.trim()} onClick={() => load(async () => agent.importRecord(text.trim()))}>Load it</button></div>
      <label className="row" style={{ color: "var(--text)", marginTop: 14 }}><input type="checkbox" style={{ width: "auto" }} checked={sure} onChange={(e) => setSure(e.target.checked)} />
        I'm sure no other device signed anything with this account that wasn't sent</label>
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
  const [loadText, setLoadText] = useState("");
  const [loaded, setLoaded] = useState("");
  const reveal = async () => { setErr(""); try { setShown(await unseal(pw)); setPw(""); } catch (e) { setErr(errText(e)); } };
  return (
    <>
      <div className="card">
        <h2>Back up</h2>
        <p className="dim small">Enter your password to see the signer's key and the 24 words. Keep both: every transaction needs both. Anyone who sees both can take everything.</p>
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
        {loaded && <div className="msg ok">{loaded}</div>}
        <label>Load a record from another device (it's merged with this one)</label>
        <textarea value={loadText} onChange={(e) => setLoadText(e.target.value)} placeholder="fqj1.…" />
        <div className="row" style={{ marginTop: 8 }}>
          <button disabled={!loadText.trim()} onClick={async () => { setErr(""); try { await agent.ready(); const r = agent.importRecord(loadText.trim()); setLoadText(""); setLoaded("Loaded: this browser now knows what the other device signed."); refresh(); } catch (e) { setErr(errText(e)); } }}>Load it</button>
        </div>
      </div>
      <div className="card">
        <h2>This browser</h2>
        <div className="row">
          <button onClick={onLock}>Lock</button>
          {!sure ? <button className="danger" onClick={() => setSure(true)}>Remove it from this browser</button> :
            <button className="danger" onClick={onForget}>Yes, remove it (I have the key and words backed up)</button>}
        </div>
        <p className="dim small">Account: <span className="mono">{agent.vault.vault}</span>. Signer: <span className="mono">{agent.address}</span>. RPC: {agent.rpc.url}. Open with <span className="mono">?rpc=…</span> to use another one (a local fork, say).</p>
      </div>
    </>
  );
}
