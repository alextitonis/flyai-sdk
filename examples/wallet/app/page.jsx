"use client";
// A test wallet for Robinhood Chain on flyai-agent-log: the browser holds the key (encrypted with your password), the
// SDK's Agent signs and sends. Holdings and NFTs come from the explorer; balances are read from the chain.
import { useCallback, useEffect, useRef, useState } from "react";
import { Agent, addressOf, localStorageStore } from "flyai-agent-log/agent-core";
import { TOKENS, newPhrase, phraseValid } from "flyai-agent-log/vault";
import { forget, saved, seal, unseal } from "../lib/keystore.js";
import { activity, addressLink, nfts as explorerNfts, tokens as explorerTokens, txLink } from "../lib/explorer.js";

const DEFAULT_RPC = "https://rpc.mainnet.chain.robinhood.com";
const rpcUrl = () => (typeof window !== "undefined" && new URLSearchParams(location.search).get("rpc")) || DEFAULT_RPC;
const short = (a) => (a ? a.slice(0, 6) + "…" + a.slice(-4) : "");
const isAddr = (a) => /^0x[0-9a-fA-F]{40}$/.test(String(a || "").trim());
const BASE = [
  { address: TOKENS.ETH, symbol: "ETH", name: "Ether", decimals: 18 },
  { address: TOKENS.FLYAI, symbol: "FLYAI", name: "fly.ai", decimals: 18 },
  { address: TOKENS.USDG, symbol: "USDG", name: "Global Dollar", decimals: 6 },
  { address: TOKENS.NVDA, symbol: "NVDA", name: "NVIDIA", decimals: 18 },
];
const customKey = (a) => `flyai-wallet:${a.toLowerCase()}:custom-tokens`;
const fmt = (n, d) => {
  const s = BigInt(n).toString().padStart(d + 1, "0"), w = s.slice(0, s.length - d), f = s.slice(s.length - d).replace(/0+$/, "").slice(0, 6);
  return Number(w).toLocaleString("en-US") + (f ? "." + f : "");
};
const symOf = (addr, holdings) => ([...(holdings || []), ...BASE].find((h) => h.address.toLowerCase() === String(addr).toLowerCase()) || { symbol: short(addr) }).symbol;
const errText = (e) => String((e && e.message) || e).replace(/^Error: /, "").slice(0, 300);

function makeAgent(secrets) {
  return new Agent({ privateKey: secrets.privateKey, phrase: secrets.phrase || undefined, rpc: rpcUrl(),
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
        <div className="brand">fly<span>.</span>ai test wallet</div>
        <span className="pill small">Robinhood Chain{rpcUrl() !== DEFAULT_RPC ? " (custom RPC)" : ""}</span>
      </div>
      {!box ? <Onboard onDone={unlocked} /> : !secrets ? <Unlock address={box.address} onDone={unlocked} /> :
        <Wallet secrets={secrets} password={password} onSecrets={setSecrets} onLock={lock} onForget={() => { forget(); lock(); setBox(null); }} />}
      <p className="dim small" style={{ marginTop: 24 }}>
        A test wallet built on <a href="https://github.com/alextitonis/flyai-sdk">flyai-agent-log</a>. Your key stays in this
        browser, encrypted with your password. Use small amounts.
      </p>
    </div>
  );
}

function Onboard({ onDone }) {
  const [mode, setMode] = useState("new");
  const [key, setKey] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setErr("");
    try {
      let privateKey = key.trim();
      if (mode === "new") privateKey = "0x" + Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");
      if (!/^(0x)?[0-9a-fA-F]{64}$/.test(privateKey)) throw new Error("a private key is 64 hex characters");
      if (!privateKey.startsWith("0x")) privateKey = "0x" + privateKey;
      if (pw.length < 8) throw new Error("use a password of at least 8 characters");
      if (pw !== pw2) throw new Error("the passwords don't match");
      setBusy(true);
      const s = { address: addressOf(privateKey), privateKey, phrase: null };
      await seal(s, pw);
      onDone(s, pw);
    } catch (e) { setErr(errText(e)); setBusy(false); }
  };
  return (
    <div className="card">
      <h2>Set up a wallet</h2>
      <div className="tabs">
        <button className={mode === "new" ? "on" : ""} onClick={() => setMode("new")}>Create a new one</button>
        <button className={mode === "import" ? "on" : ""} onClick={() => setMode("import")}>Import a private key</button>
      </div>
      {mode === "import" && (<><label>Private key</label><input type="password" value={key} onChange={(e) => setKey(e.target.value)} placeholder="0x…" autoComplete="off" /></>)}
      <label>Password (unlocks the wallet in this browser)</label>
      <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" />
      <label>Password again</label>
      <input type="password" value={pw2} onChange={(e) => setPw2(e.target.value)} autoComplete="new-password" onKeyDown={(e) => e.key === "Enter" && go()} />
      <div className="row" style={{ marginTop: 14 }}><button className="primary" disabled={busy} onClick={go}>{busy ? "Encrypting…" : "Continue"}</button></div>
      {mode === "new" && <p className="dim small">After this, back the key up from Settings: it is the only copy.</p>}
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

function Wallet({ secrets, password, onSecrets, onLock, onForget }) {
  const agentRef = useRef(null);
  if (!agentRef.current || agentRef.current.__phrase !== secrets.phrase) {
    agentRef.current = makeAgent(secrets);
    agentRef.current.__phrase = secrets.phrase;
  }
  const agent = agentRef.current;
  const [tab, setTab] = useState("home");
  const [holdings, setHoldings] = useState(null);
  const [nftList, setNftList] = useState(null);
  const [vault, setVault] = useState(null);
  const [note, setNote] = useState(null);
  const [confirm, setConfirm] = useState(null);

  const refresh = useCallback(async () => {
    const custom = JSON.parse(localStorage.getItem(customKey(agent.address)) || "[]");
    let listed = [];
    try { listed = await explorerTokens(agent.address); } catch { /* explorer down: the base list and custom tokens still work */ }
    const all = new Map();
    for (const t of [...BASE, ...listed, ...custom]) if (!all.has(t.address.toLowerCase())) all.set(t.address.toLowerCase(), t);
    const rows = await Promise.all([...all.values()].map(async (t) => {
      try { return { ...t, balance: await agent.balanceOf(t.address) }; } catch { return { ...t, balance: 0n }; }
    }));
    setHoldings(rows.filter((t) => t.balance > 0n || BASE.some((b) => b.address === t.address) || custom.some((c) => c.address.toLowerCase() === t.address.toLowerCase())));
    agent.status().then(setVault).catch((e) => setVault({ error: errText(e) }));
    explorerNfts(agent.address).then(setNftList).catch(() => setNftList([]));
  }, [agent]);
  useEffect(() => { refresh(); }, [refresh]);

  // every money move goes through here: a summary to confirm, then the action, then a fresh look
  const ask = (title, rows, run, danger) => setConfirm({ title, rows, run, danger });
  const doIt = async () => {
    const c = confirm; setConfirm({ ...c, busy: true });
    try {
      const r = await c.run();
      const hash = r && (r.hash || (r.hashes && r.hashes[r.hashes.length - 1]));
      setNote({ kind: "ok", text: c.title + ": done.", hash });
    } catch (e) { setNote({ kind: "err", text: errText(e) }); }
    setConfirm(null);
    refresh();
  };

  const tabs = [["home", "Holdings"], ["nfts", "NFTs"], ["send", "Send"], ["swap", "Convert"], ["vault", "Quantum Vault"], ["activity", "Activity"], ["settings", "Settings"]];
  return (
    <>
      <div className="card">
        <div className="row between">
          <div>
            <div className="dim small">Your address</div>
            <div className="mono">{agent.address}</div>
          </div>
          <div className="row">
            <button onClick={() => navigator.clipboard.writeText(agent.address)}>Copy</button>
            <button onClick={refresh}>Refresh</button>
          </div>
        </div>
      </div>
      <div className="tabs">{tabs.map(([k, l]) => <button key={k} className={tab === k ? "on" : ""} onClick={() => { setTab(k); setNote(null); }}>{l}</button>)}</div>
      {note && <div className={"msg " + note.kind} style={{ marginBottom: 14 }}>{note.text} {note.hash && <a href={txLink(note.hash)} target="_blank" rel="noreferrer">View transaction</a>}</div>}
      {tab === "home" && <Holdings agent={agent} holdings={holdings} vault={vault} onAdded={refresh} />}
      {tab === "nfts" && <Nfts agent={agent} list={nftList} ask={ask} />}
      {tab === "send" && <Send agent={agent} holdings={holdings} ask={ask} />}
      {tab === "swap" && <Swap agent={agent} holdings={holdings} ask={ask} />}
      {tab === "vault" && <Vault agent={agent} vault={vault} holdings={holdings} secrets={secrets} password={password} onSecrets={onSecrets} ask={ask} />}
      {tab === "activity" && <Activity agent={agent} />}
      {tab === "settings" && <Settings agent={agent} secrets={secrets} onLock={onLock} onForget={onForget} />}
      {confirm && (
        <div className="modal">
          <div className="card">
            <h2>{confirm.title}</h2>
            <div className="kv">{confirm.rows.flatMap(([k, v]) => [<span key={k + ":k"}>{k}</span>, <span key={k + ":v"} className="mono">{v}</span>])}</div>
            {confirm.danger && <div className="msg warn">{confirm.danger}</div>}
            <div className="row" style={{ marginTop: 16 }}>
              <button className="primary" disabled={confirm.busy} onClick={doIt}>{confirm.busy ? "Sending…" : "Confirm"}</button>
              <button disabled={confirm.busy} onClick={() => setConfirm(null)}>Cancel</button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

function TokenIcon({ t }) { return t.icon ? <img src={t.icon} alt="" /> : <span className="dot" />; }

function Holdings({ agent, holdings, vault, onAdded }) {
  const [addr, setAddr] = useState("");
  const [err, setErr] = useState("");
  const add = async () => {
    setErr("");
    try {
      if (!isAddr(addr)) throw new Error("paste a token contract address");
      const info = await agent.tokenInfo(addr.trim());
      const k = customKey(agent.address), list = JSON.parse(localStorage.getItem(k) || "[]");
      if (!list.some((t) => t.address.toLowerCase() === info.address.toLowerCase())) list.push(info);
      localStorage.setItem(k, JSON.stringify(list));
      setAddr(""); onAdded();
    } catch (e) { setErr(errText(e)); }
  };
  const v = vault && vault.vault;
  return (
    <>
      <div className="card">
        <h2>Wallet</h2>
        {!holdings ? <div className="dim">Loading…</div> : (
          <div className="list">{holdings.map((t) => (
            <div key={t.address}>
              <div className="tok"><TokenIcon t={t} /><div><div>{t.symbol}</div><div className="dim small">{t.name}</div></div></div>
              <div>{fmt(t.balance, t.decimals)}</div>
            </div>))}
          </div>)}
        <label>Add a token by address</label>
        <div className="row"><input className="grow" value={addr} onChange={(e) => setAddr(e.target.value)} placeholder="0x… token contract" /><button onClick={add}>Add</button></div>
        {err && <div className="msg err">{err}</div>}
      </div>
      <div className="card">
        <h2>Quantum Vault</h2>
        {!v ? <div className="dim">{vault && vault.error ? vault.error : "Loading…"}</div> : !v.setUp ? <div className="dim">Not set up yet: see the Quantum Vault tab.</div> : (
          <div className="list">{Object.entries(v.balances).map(([sym, amt]) => <div key={sym}><span>{sym}</span><span>{amt}</span></div>)}</div>)}
      </div>
    </>
  );
}

function Nfts({ agent, list, ask }) {
  const [pick, setPick] = useState(null);
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("1");
  if (!list) return <div className="card dim">Loading…</div>;
  if (!list.length) return <div className="card dim">No NFTs in this wallet.</div>;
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
          <label>To address</label><input value={to} onChange={(e) => setTo(e.target.value)} placeholder="0x…" />
          {pick.standard === "ERC-1155" && (<><label>Amount</label><input value={amount} onChange={(e) => setAmount(e.target.value)} /></>)}
          <div className="row" style={{ marginTop: 12 }}>
            <button className="primary" disabled={!isAddr(to)} onClick={() => ask("Send NFT", [["NFT", `${pick.name} #${pick.id}`], ["Collection", short(pick.collection)], ["To", to.trim()], ...(pick.standard === "ERC-1155" ? [["Amount", amount]] : [])],
              () => agent.sendNft(pick.collection, pick.id, to.trim(), BigInt(amount || "1")))}>Review</button>
            <button onClick={() => setPick(null)}>Close</button>
          </div>
        </div>)}
    </div>
  );
}

function TokenSelect({ holdings, value, onChange, extra = [] }) {
  const all = [...(holdings || []), ...extra.filter((e) => !(holdings || []).some((h) => h.address.toLowerCase() === e.address.toLowerCase()))];
  return <select value={value} onChange={(e) => onChange(e.target.value)}>{all.map((t) => <option key={t.address} value={t.address}>{t.symbol}{t.balance !== undefined ? ` (${fmt(t.balance, t.decimals)})` : ""}</option>)}</select>;
}

function Send({ agent, holdings, ask }) {
  const [token, setToken] = useState(TOKENS.ETH);
  const [amount, setAmount] = useState("");
  const [to, setTo] = useState("");
  const t = (holdings || []).find((h) => h.address === token) || BASE[0];
  return (
    <div className="card">
      <h2>Send from the wallet</h2>
      <label>Token</label><TokenSelect holdings={holdings} value={token} onChange={setToken} />
      <label>Amount</label>
      <div className="row"><input className="grow" value={amount} onChange={(e) => setAmount(e.target.value)} placeholder="0.0" />
        {t.balance !== undefined && <button onClick={() => setAmount(fmt(t.balance, t.decimals).replace(/,/g, ""))}>Max</button>}</div>
      <label>To address</label><input value={to} onChange={(e) => setTo(e.target.value)} placeholder="0x…" />
      <div className="row" style={{ marginTop: 14 }}>
        <button className="primary" disabled={!amount || !isAddr(to)} onClick={() => ask("Send", [["Amount", `${amount} ${t.symbol}`], ["To", to.trim()], ["From", "your wallet"]], () => agent.transfer(token, amount, to.trim()))}>Review</button>
      </div>
      {t.symbol === "ETH" && <p className="dim small">Keep a little ETH for gas.</p>}
    </div>
  );
}

function Swap({ agent, holdings, ask }) {
  const [from, setFrom] = useState(TOKENS.ETH);
  const [to, setTo] = useState(TOKENS.USDG);
  const [amount, setAmount] = useState("");
  const [quote, setQuote] = useState(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const sym = (a) => ([...(holdings || []), ...BASE].find((h) => h.address.toLowerCase() === a.toLowerCase()) || { symbol: short(a) }).symbol;
  useEffect(() => { setQuote(null); }, [from, to, amount]);
  const getQuote = async () => {
    setErr(""); setBusy(true);
    try {
      if (from.toLowerCase() === to.toLowerCase()) throw new Error("pick two different tokens");
      setQuote(await agent.quoteSwap(from, to, amount));
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  return (
    <div className="card">
      <h2>Convert</h2>
      <label>From</label><TokenSelect holdings={holdings} value={from} onChange={setFrom} />
      <label>Amount</label><input value={amount} onChange={(e) => setAmount(e.target.value)} placeholder="0.0" />
      <label>To</label><TokenSelect holdings={holdings} value={to} onChange={setTo} extra={BASE} />
      <div className="row" style={{ marginTop: 14 }}>
        <button disabled={!amount || busy} onClick={getQuote}>{busy ? "Quoting…" : "Get a quote"}</button>
        {quote && <button className="primary" onClick={() => ask("Convert", [["Pay", `${amount} ${sym(from)}`], ["Get about", `${quote.amountOutText} ${sym(to)}`], ["Route", "Relay (relay.link)"]],
          () => agent.swap(from, to, amount, { quoted: quote }))}>Review</button>}
      </div>
      {quote && <div className="msg ok">You get about {quote.amountOutText} {sym(to)}.</div>}
      {err && <div className="msg err">{err}</div>}
      <p className="dim small">Swaps go through Relay. Every transaction in the route is checked before it is sent: only Relay's contracts, and only your input token approved.</p>
    </div>
  );
}

function Vault({ agent, vault, holdings, secrets, password, onSecrets, ask }) {
  const v = vault && vault.vault;
  const [words, setWords] = useState(null);
  const [saved, setSaved] = useState(false);
  const [mine, setMine] = useState("");
  const [err, setErr] = useState("");
  const [dTok, setDTok] = useState(TOKENS.FLYAI);
  const [dAmt, setDAmt] = useState("");
  const [wTok, setWTok] = useState(TOKENS.FLYAI);
  const [wAmt, setWAmt] = useState("");
  const [wTo, setWTo] = useState("");
  if (!v) return <div className="card dim">{vault && vault.error ? vault.error : "Loading…"}</div>;

  // the phrase is the vault's post-quantum key: kept encrypted with the wallet's key
  const keep = async (phrase) => {
    const s = { ...secrets, phrase };
    await seal(s, password.current);
    onSecrets(s);
  };
  const usePhrase = async () => {
    setErr("");
    try {
      if (!phraseValid(mine)) throw new Error("that isn't 24 valid words (a word mistyped?)");
      const probe = makeAgent({ ...secrets, phrase: mine });
      if (v.setUp && !(await probe.vault.phraseMatches(mine, agent.address))) throw new Error("this phrase isn't the one behind this vault");
      await keep(mine.trim().toLowerCase().split(/\s+/).join(" "));
    } catch (e) { setErr(errText(e)); }
  };

  if (!secrets.phrase) {
    return (
      <div className="card">
        <h2>Quantum Vault</h2>
        <p className="dim">Tokens in the vault need TWO keys to move: this wallet AND a post-quantum one-time signature from 24 words.
          Someone who breaks the wallet's key still can't take them out.</p>
        {!v.setUp && !words && <button className="primary" onClick={() => setWords(newPhrase())}>Create my 24 words</button>}
        {words && (
          <>
            <div className="msg warn">Write these 24 words down, offline. With this wallet they are the only way to take tokens out of the vault.</div>
            <div className="words" style={{ marginTop: 12 }}>{words.split(" ").map((w, i) => <span key={i}><b>{i + 1}</b>{w}</span>)}</div>
            <label className="row" style={{ color: "var(--text)" }}><input type="checkbox" style={{ width: "auto" }} checked={saved} onChange={(e) => setSaved(e.target.checked)} /> I wrote them down</label>
            <button className="primary" disabled={!saved} onClick={async () => { await keep(words); setWords(null); }}>Continue</button>
          </>)}
        <label>{v.setUp ? "This wallet's vault is set up: enter its 24 words" : "Or use 24 words you already have (from the fly.ai vault page)"}</label>
        <textarea value={mine} onChange={(e) => setMine(e.target.value)} placeholder="word1 word2 …" />
        <div className="row" style={{ marginTop: 10 }}><button onClick={usePhrase} disabled={!mine.trim()}>Use these words</button></div>
        {err && <div className="msg err">{err}</div>}
      </div>
    );
  }
  if (!v.setUp) {
    return (
      <div className="card">
        <h2>Quantum Vault</h2>
        <p className="dim">One transaction registers your first one-time key.</p>
        <button className="primary" onClick={() => ask("Set up the vault", [["Key", "#1 of your 24 words"], ["Cost", "gas only"]], () => agent.setupVault())}>Set up the vault</button>
      </div>
    );
  }
  const vaultTokens = BASE.map((t) => ({ ...t, balance: undefined }));
  return (
    <>
      <div className="card">
        <h2>Quantum Vault</h2>
        <div className="list">{Object.entries(v.balances).map(([sym, amt]) => <div key={sym}><span>{sym}</span><span>{amt}</span></div>)}</div>
        <p className="dim small">Next one-time key: #{v.keyIndex + 1}. Other tokens than FLYAI (ETH included) need 200,000 FLYAI in the vault first.</p>
        {v.pending && (
          <div className="msg warn">A signed {v.pending.kind} is waiting{v.pending.sent ? " (sent, not mined)" : ""}. Send it again before anything else: a one-time key never signs two different calls.
            <div style={{ marginTop: 8 }}><button onClick={() => ask("Send the waiting call again", [["Call", v.pending.kind]], () => agent.resendPending())}>Send again</button></div>
          </div>)}
      </div>
      <div className="card">
        <h2>Deposit</h2>
        <TokenSelect holdings={holdings} value={dTok} onChange={setDTok} />
        <label>Amount</label><input value={dAmt} onChange={(e) => setDAmt(e.target.value)} placeholder="0.0" />
        <div className="row" style={{ marginTop: 12 }}><button className="primary" disabled={!dAmt} onClick={() => ask("Deposit into the vault", [["Amount", `${dAmt} ${symOf(dTok, holdings)}`]], () => agent.deposit(dTok, dAmt))}>Review</button></div>
      </div>
      <div className="card">
        <h2>Withdraw or pay</h2>
        <TokenSelect holdings={vaultTokens} value={wTok} onChange={setWTok} />
        <label>Amount</label><input value={wAmt} onChange={(e) => setWAmt(e.target.value)} placeholder="0.0" />
        <label>To (empty: this wallet)</label><input value={wTo} onChange={(e) => setWTo(e.target.value)} placeholder="0x…" />
        <div className="row" style={{ marginTop: 12 }}>
          <button className="primary" disabled={!wAmt || (wTo && !isAddr(wTo))} onClick={() => ask(wTo ? "Pay from the vault" : "Withdraw", [["Amount", `${wAmt} ${symOf(wTok, holdings)}`], ["To", wTo.trim() || "this wallet"], ["Signs with", `one-time key #${v.keyIndex + 1}`]],
            () => agent.withdraw(wTok, wAmt, wTo.trim() || agent.address))}>Review</button>
        </div>
      </div>
    </>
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

function Settings({ agent, secrets, onLock, onForget }) {
  const [pw, setPw] = useState("");
  const [shown, setShown] = useState(null);
  const [err, setErr] = useState("");
  const [sure, setSure] = useState(false);
  const reveal = async () => { setErr(""); try { setShown(await unseal(pw)); setPw(""); } catch (e) { setErr(errText(e)); } };
  return (
    <>
      <div className="card">
        <h2>Back up</h2>
        <p className="dim small">Enter your password to see the private key{secrets.phrase ? " and the vault's 24 words" : ""}. Anyone who sees them can take everything.</p>
        {!shown ? (
          <div className="row"><input className="grow" type="password" value={pw} onChange={(e) => setPw(e.target.value)} placeholder="password" /><button onClick={reveal}>Show</button></div>
        ) : (
          <>
            <label>Private key</label><div className="mono">{shown.privateKey}</div>
            {shown.phrase && (<><label>Vault words</label><div className="words">{shown.phrase.split(" ").map((w, i) => <span key={i}><b>{i + 1}</b>{w}</span>)}</div></>)}
            <div className="row" style={{ marginTop: 12 }}><button onClick={() => setShown(null)}>Hide</button></div>
          </>)}
        {err && <div className="msg err">{err}</div>}
      </div>
      <div className="card">
        <h2>This browser</h2>
        <div className="row">
          <button onClick={onLock}>Lock</button>
          {!sure ? <button className="danger" onClick={() => setSure(true)}>Remove wallet from this browser</button> :
            <button className="danger" onClick={onForget}>Yes, remove it (I have the key backed up)</button>}
        </div>
        <p className="dim small">RPC: {agent.rpc.url}. Open with <span className="mono">?rpc=…</span> to use another one (a local fork, say).</p>
      </div>
    </>
  );
}
