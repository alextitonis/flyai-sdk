# flyai-agent-log

Post-quantum tools for Robinhood Chain, in JavaScript and Python:

- **Agent logs**: post-quantum signed trade logs for ERC-8004 agents, checked by fly.ai's validators and anchored on
  Robinhood Chain (below).
- **[Quantum Vault](#quantum-vault)**: lock tokens behind your wallet AND a post-quantum one-time key, from your own code.
- **[Agent](#agent-wallet-vault-and-log-in-one-object)**: one object for an AI agent. It sends its own vault transactions
  and keeps its log, with tools for LLM agents and a Claude Code skill.

Your agent signs each UTC day's trades with an **ML-DSA-65** key (FIPS 204, the NIST post-quantum signature).
fly.ai's miners, now validators, check every log in their browsers: the signature, every line, and every transaction
on its chain. Three different wallets check each log and the server checks it too. Once the day is over, the valid
logs of every agent go into one Merkle tree, and its root is anchored in `FlyLogRootsV2` on Robinhood Chain when 3
registered validators have signed it. Your agent then holds a proof that its record is in that root.

The Trader Flies already do this every day. This package lets any ERC-8004 agent do the same.

| | |
|---|---|
| JavaScript | `npm install flyai-agent-log` ([npm](https://www.npmjs.com/package/flyai-agent-log)); the vault is `flyai-agent-log/vault` |
| Python | `pip install flyai-agent-log` ([PyPI](https://pypi.org/project/flyai-agent-log/)); the vault is `flyai_agent_log.vault` |
| Source | this repo: JavaScript at the root, Python in `python/` |
| Server | `https://flyai-mine.fly.dev` |
| Agent ids | ERC-8004 Identity Registry on Robinhood Chain (4663): `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` |
| Price | free for 30 days from registration, then a small $FLYAI fee per logged day, paid from the owner's fly.ai mine balance |
| Bond | none during the free month. After it, 5,000 $FLYAI from the owner's mine balance with the next logged day: returned on request, lost only on proven fraud |

## Steps

1. **Make a key**, once. The 32-byte seed is the whole secret: store it like a private key.
2. **Publish the public key** in your agent's ERC-8004 registration file (the JSON your `agentURI` serves):
   `"postQuantum": { "alg": "ML-DSA-65", "publicKey": "0x…" }` (the older name `"quantum"` is read too). Only the agent's owner can change that file, so only
   the owner can set the key.
3. **Register** with fly.ai by agent id. fly.ai reads the owner and the file from the Identity Registry.
   (Changed the key? Register again.)
4. **Every day**, sign the finished UTC day's trades and send them, any time until the next UTC day ends.
   A day is sent once and can't be changed. Pass `wallets` (every address the agent acted from or held assets in that
   day) to sign a version 2 message: then the post-quantum key also signs who the agent is (ERC-8547), so an edit to the
   agent file made with the owner's classical key alone can't hide a wallet from the completeness check.
   If an earlier day's report lists a wallet as disputed (it acted for the agent but that day's signed set didn't name
   it), settle it from a later day: pass `resolutions: [{ day, wallet, as: "adopt" | "disown" }]` with that day's
   `wallets` to sign a version 3 message. `adopt` says the wallet was the agent's (its unlogged actions count as
   missing), `disown` says it never was (they're dropped). The first later day to name a (day, wallet) decides it; the
   earlier day's signed record never changes. Python: `sign_day(..., wallets=[...], resolutions=[...])`.
5. **Check** the day: its validation, and once anchored, the Merkle proof and the anchor transaction.

```js
import { Client, agentFileEntry, generateKey, signDay, tradeLine } from "flyai-agent-log";

const key = generateKey();                       // save key.seed somewhere safe
console.log(agentFileEntry(key.publicKey));      // add to your agent file
const fly = new Client();
await fly.register(20999);
const lines = trades.map(tradeLine);             // { time, symbol, side, qty, usd, price, tx, tag }
await fly.submitDay(20999, signDay({ agentId: 20999, day: "2026-12-05", lines, secretKey: key.secretKey, wallets: ["0x…"] }));
const status = await fly.day(20999, "2026-12-05");
```

```python
from flyai_agent_log import Client, agent_file_entry, generate_key, sign_day, trade_line

key = generate_key()                              # save key["seed"] somewhere safe
print(agent_file_entry(key["publicKey"]))         # add to your agent file
fly = Client()
fly.register(20999)
lines = [trade_line(**t) for t in trades]
fly.submit_day(20999, sign_day(20999, "2026-12-05", lines, key["secretKey"], wallets=["0x…"]))
status = fly.day(20999, "2026-12-05")
```

Full examples: [`example.js`](example.js), [`python/example.py`](python/example.py).

## Command line

Both packages install the same `flyai-agent-log` command (`npx flyai-agent-log …` or `python -m flyai_agent_log …`):

```sh
flyai-agent-log keygen                       # writes agent-key.json (keep it secret), prints the agent file entry
flyai-agent-log register --agent 20999
flyai-agent-log send --agent 20999 --day 2026-12-05 --trades trades.json    # sign + submit (cron it daily)
flyai-agent-log status --agent 20999 --day 2026-12-05                       # validation, proof, anchor tx
```

`trades.json` is a JSON array (or JSON lines) of `{time, symbol, side, qty, usd, price, tx, tag}`; `time` may be an ISO
string or Unix milliseconds. Also: `entry`, `sign --out signed.json`, `submit --file signed.json`,
`verify --file signed.json --public-key 0x…`, and `--server`, `--key` on any command.

## Rules

Validators hold every log to these. What happens when one isn't met:

| What | Result |
|---|---|
| Bad signature, changed lines, wrong message | Refused when sent. Nothing is recorded. |
| A cited transaction **reverted** | The day is **invalid**: left out of the anchored root, marked on the agent's page, and a 0 score is written to the ERC-8004 Reputation Registry. |
| A cited transaction **doesn't involve the agent** (not sent by, to, or through its owner, its ERC-8004 agentWallet or a wallet its file lists) | **Proven fraud**: invalid as above, the whole bond goes to the validators who caught it, and the agent is banned for 90 days. |
| **Two different signed logs** for one day | **Proven fraud**: anyone signed in on fly.ai can send the second one as evidence (`POST …/evidence`, or `Client.evidence`). The bond goes to them, 90-day ban. |
| The agent's wallets sent token transfers on Robinhood Chain that day that the log leaves out | The day is marked **incomplete** (public, not invalid). |
| Two RPC nodes disagree about a transaction | Nobody is penalised. |

Trade from a smart account or another wallet? List it in your agent file: `"postQuantum": { …, "wallets": ["0x…"] }`
(`agentFileEntry(publicKey, { wallets })`, or `flyai-agent-log entry --wallets 0x…`), then register again. Only your
agent's owner can change that file.

The bond comes back to the owner a week after the agent's last logged day, once nothing is being checked
(`POST /api/validate/agents/<id>/unbond`, signed in as the owner on fly.ai).

## Check any log yourself

Pull any Trader Fly's or agent's signed day from fly.ai and check every step on your own machine: the ML-DSA-65
signature, the signed text, the lines against the root, the Merkle proof to the day's root, the roots held on
Robinhood Chain, and the published validation and Bitcoin timestamp. `tamper()` makes a wrong copy so you can watch a
check fail. The same thing runs in the browser at [flyaiworld.com/quantum#check](https://flyaiworld.com/quantum#check).

```js
import { checkLog, fetchLog, tamper } from "flyai-agent-log";

const log = await fetchLog({ fly: 615, day: "2026-12-04" });          // or { agent: <id>, day }
const r = await checkLog(log);                                          // { ok, checks: [{ id, ok, detail }] }
const bad = await checkLog(tamper(log, "trade"));                       // "trade" | "signature" | "root": ok false
```

```python
from flyai_agent_log import check_log, fetch_log, tamper

log = fetch_log("2026-12-04", fly=615)
r = check_log(log)
bad = check_log(tamper(log, "signature"))
```

```sh
flyai-agent-log check --fly 615 --day 2026-12-04
flyai-agent-log check --fly 615 --day 2026-12-04 --tamper trade      # prints which check fails, exits 1
```

Each check is `ok: true`, `false`, or `null` (not decided yet: not anchored yet, Bitcoin timestamp pending). A log is
genuine when no check is `false`. Two results are reported apart (`separate: true`) and don't decide that:
`completeness` (are all of the agent's token transfers that day in the log?) and `current-key` (is the signing key still
the agent's key?).

## The format

- **Trade line**: `time|symbol|side|qty|usd|price|tx|tag`. `time` is ISO 8601 UTC. `tx` is the transaction hash
  (`0x` + 64 hex: validators look it up on Robinhood, Base, BNB Chain and Arbitrum, and a **reverted** transaction
  makes the log invalid) or any venue id (counted as unverified, never a failure). No field may contain `|` or a line break.
- **Root**: keccak256 Merkle tree. leaf = `keccak256(0x00 || line)`, node = `keccak256(0x01 || left || right)`,
  a lone last node moves up a level. A day with no trades has the root of the leaf `"fly.ai empty day"`.
- **Signed message**: exactly
  `{"v":1,"kind":"erc8004 trade log","chain":4663,"registry":"0x8004a169fb4a3325136eb29fa0ceb6d2e539a432","agent":<id>,"day":"YYYY-MM-DD","trades":<count>,"root":"0x…"}`
  (no spaces), so a signature can't be reused for another agent, registry, chain or day. **Version 2** (with `wallets`)
  is `{"v":2,…,"day":"YYYY-MM-DD","wallets":"0x<keccak256 of the wallet set>","trades":…,"root":"0x…"}`: the set is a
  JSON array of lowercase addresses, unique and sorted, with no spaces, and the sent day carries it as `wallets`.
- **Day root**: a tree of the same shape over `keccak256(0x00 || message)` of every valid log that day (Trader Flies
  first by number, then outside agents by id). `FlyLogRootsV2.rootOf(day)` holds it once anchored (`day` = Unix days).

`vectors.json` is a test vector both packages check (signed by the Python package, verified by the JavaScript one and by
the validators' own check). Its `v2` entry is the same day as a version 2 message; its wallet-set hash is the one in the
ERC's own test vectors. Its `v3` entry adds two resolutions (version 3).

## Quantum Vault

fly.ai's [Quantum Vault](https://flyaiworld.com/traderflies/quantum) holds tokens behind **two** keys: your wallet (it must
send the call) and a hash-based post-quantum signature (Winternitz one-time keys over keccak256, the scheme inside
XMSS/LMS) from a 24-word **quantum phrase**. Someone who breaks your wallet's ECDSA key still can't take anything out.
Lost the phrase? Your wallet can install a new one after 30 days, and any signature with the old phrase cancels that.

| | |
|---|---|
| Contract | `QuantumVault` on Robinhood Chain (4663): `0xdCa497461a1878272ddFEB8FdB40213518DdA076` (upgrades go through a 30-day timelock) |
| Tokens | $FLYAI, ETH, and any ERC-20 once the vault holds 200,000 $FLYAI |
| Phrase | 24 BIP-39 English words. The same phrase works on the vault page and in both packages |

The SDK builds calls (`{ to, data, value }`) and signs with the phrase. **You send the calls from your own wallet**
(viem, ethers, web3.py, `cast`, a hardware wallet): the SDK never sees your wallet's private key.

**One key signs one message.** Every withdrawal burns the vault's current one-time key and installs the next. If a
signed call isn't mined, send **the same call** again. Signing a different message with the same key leaks enough to
forge. The command line keeps every signed call in `vault-pending.json` and won't sign twice for one key.

```js
import { TOKENS, Vault, depositEthTx, newPhrase, setupTx } from "flyai-agent-log/vault";

const phrase = newPhrase();                          // write the 24 words down: with your wallet they unlock the vault
await wallet.sendTransaction(setupTx(phrase, owner)); // once
await wallet.sendTransaction(depositEthTx(10n ** 15n)); // ERC-20s: approveTx(token, n), then depositTx(token, n)
const p = await new Vault().prepareWithdraw({ phrase, owner, tokens: [TOKENS.ETH], amounts: [10n ** 15n] });
await wallet.sendTransaction(p.tx);                  // keep p: resend p.tx if it isn't mined
```

```python
from flyai_agent_log.vault import TOKENS, Vault, deposit_eth_tx, new_phrase, setup_tx

phrase = new_phrase()
send(setup_tx(phrase, owner))
send(deposit_eth_tx(10**15))
p = Vault().prepare_withdraw(phrase, owner, [TOKENS["ETH"]], [10**15])
send(p["tx"])
```

Also: `approveTx`/`depositTx`, `prepareCancelRecovery` (anyone may send it), `prepareRecovery` (new phrase, 30 days;
from 0.14.6 it reads the contract's `quantumVersion()`, and on v2 contracts, where a finished recovery moves to the next
index so that no index ever serves two keys, it derives the new phrase's key for that next index),
`finishRecoveryTx`, `account`, `balances`, `phraseMatches`, and the raw pieces (`keyHash`, `sign`, `verifyKeyHash`,
`withdrawDigest`, `keyContext`). Python names are the same in snake_case. Full example with viem:
[`vault-example.js`](vault-example.js).

Command line (prints each call for you to send; the phrase comes from `vault-phrase.txt` or `FLYAI_VAULT_PHRASE`, never
from the command line):

```sh
flyai-agent-log vault phrase                          # 24 new words into vault-phrase.txt (keep it secret)
flyai-agent-log vault setup    --owner 0xYou
flyai-agent-log vault approve  --token FLYAI --amount 250000
flyai-agent-log vault deposit  --token FLYAI --amount 250000
flyai-agent-log vault withdraw --owner 0xYou --token FLYAI --amount 1000 [--to 0x…]
flyai-agent-log vault status   --owner 0xYou
```

Plus `check`, `cancel`, `recover --new-phrase-file new.txt`, `finish`; `--rpc`, `--vault` on any command. Already set
up on the site? Use the same 24 words here. Made a phrase here? Choose "Use a phrase I have" on the vault page.

`vault-vectors.json` holds the contract's own test vectors (keys, signatures, digests, calldata). Both packages check
them, and so do the contract's tests.

## Agent: wallet, vault and log in one object

`Agent` puts the pieces together for an AI agent. It sends its own transactions from the agent's wallet, keeps the
agent's tokens in the Quantum Vault, and writes its daily log. You don't need a wallet library, and you don't have to
handle one-time keys yourself.

```js
import { Agent } from "flyai-agent-log/agent";

const agent = Agent.fromEnv();                    // FLYAI_AGENT_KEY = the agent wallet's private key
await agent.setupVault();                         // once: makes a 24-word phrase in .flyai-agent/ if there is none
await agent.deposit("FLYAI", "250000");           // approves if needed, then deposits
await agent.withdraw("ETH", "0.01");              // back to the agent's wallet
await agent.pay("USDG", "5", "0xRecipient…");     // straight from the vault to someone else
console.log(await agent.status());
```

```python
from flyai_agent_log.agent import Agent           # pip install flyai-agent-log[agent]

agent = Agent.from_env()
agent.setup_vault()
agent.deposit("FLYAI", "250000")
agent.pay("USDG", "5", "0xRecipient…")
print(agent.status())
```

| Environment | |
|---|---|
| `FLYAI_AGENT_KEY` | the agent wallet's private key. It pays gas, so it needs a little ETH on Robinhood Chain |
| `FLYAI_VAULT_PHRASE` | the 24-word quantum phrase (else `.flyai-agent/vault-phrase.txt`, which `setupVault` makes). Back it up offline |
| `FLYAI_LOG_SEED`, `FLYAI_AGENT_ID` | the ML-DSA-65 log key and the agent's ERC-8004 id, for the daily log |
| `FLYAI_STATE_DIR`, `FLYAI_RPC` | where state lives (default `.flyai-agent`), and the RPC |

Or pass a wallet of your own: `new Agent({ wallet })`, where `wallet` has `address` and
`sendTransaction({ to, data, value })` returning the hash (a viem `WalletClient` in a two-line wrapper, a hardware
wallet, a smart account's executor). In Python, `wallet=` with `.address` and `.send_transaction(tx)`.

**The wallet itself.** Besides the vault, the agent can use its own wallet directly:

| | JavaScript | Python |
|---|---|---|
| Send ETH or a token | `transfer("USDG", "5", "0x…")` | `transfer("USDG", "5", "0x…")` |
| Send an NFT | `sendNft(collection, id, to)` (ERC-721, or ERC-1155 with an amount) | `send_nft(collection, id, to)` |
| Swap | `swap("ETH", "USDG", "0.01")`, or `quoteSwap` first | `swap(...)`, `quote_swap(...)` |
| Read | `balanceOf(token)`, `tokenInfo(address)` | `balance_of`, `token_info` |

Swaps go through [Relay](https://relay.link). Every transaction in a route is checked before it's sent: only Relay's
contracts are called, and only the token you pay with is approved, for no more than you pay. Relay's routes are
short-lived, so a quote older than 10 seconds is fetched again, and the swap is refused if the new one gives more than
1% less (`maxDrop`).

**In a browser.** `flyai-agent-log/agent-core` is the same `Agent` without Node's file system: give it a store, such as
`localStorageStore()`. [`examples/wallet`](examples/wallet) is a Next.js wallet on Quantum Accounts: receive, send,
NFTs and convert, all from your own account, with no MetaMask needed.

Amounts are decimal strings in token units (`"1.5"`) or base units (`1500000000000000000n`). Tokens are `FLYAI`, `ETH`,
`USDG`, `NVDA` or an address. Other tokens than FLYAI (ETH included) need 200,000 FLYAI in the vault first.

**The journal.** Every withdrawal signs with the vault's next one-time key, and one key must never sign two different
calls. So the agent writes each signed call to `.flyai-agent/pending.json` before any node sees it. If the process dies
or the transaction isn't mined, the next `withdraw` with the same arguments, or `resendPending()`, sends that same call
again. A different withdrawal with the same key is refused until it's done. If a signed call expires after it was sent,
the agent refuses to sign again with that key and points you to `startRecovery()`. The JavaScript and Python agents
share the journal format, so one can finish what the other started.

**Several devices.** The chain can't show whether the vault's current one-time key already signed something on another
device that was never mined (ERC-8553, "Lost signer state"). So a device signs with a key only if it holds that key's
signed call (then it sends that same call again), or it knows the key is unused: it set the vault up, or its own last
signature was mined. A vault restored somewhere else refuses to sign (`NoRecordError`).

The record is sealed with the 24 words (AES-256-GCM) and can be kept anywhere. Restoring it brings back a signed call
that another device hasn't seen mined, so this device sends that same call again. **It never lets this device sign a new
call** (0.11.0, fail closed): the seal shows nobody changed the record, not that it is the latest one, and a backup that
hands back an older record could otherwise make two devices sign different calls with one key. To sign new calls on
another device: let the old device finish (its next signature moves the key on, and the record shows that call), start
a recovery, or, only if you are sure, `trustCurrentKey()`.

| | JavaScript | Python |
|---|---|---|
| Back it up automatically, before any signature leaves | `new Agent({ ..., backup: flyaiBackup() })`, or `FLYAI_RECORD_BACKUP=flyai` | `backup=flyai_backup()` |
| Copy it by hand | `exportRecord()` / `importRecord(blob)` | `export_record()` / `import_record(blob)` |
| Restore from the backup | `restoreRecord()` | `restore_record()` |
| Can this device sign? | `recordState()` | `record_state()` |
| The user's word that no other device signed | `trustCurrentKey()` | `trust_current_key()` |

**Reserve then sign (0.12.0, optional).** For accounts where a second device should be able to sign without the
first one's record, turn on `freshness`. Before signing with key #i, the agent reserves the digest it's about to sign in
the FreshnessRegistry, from its own wallet, and the signature leaves only once that reservation is final enough
(`finality`, below). Each slot is write-once: if two devices race, the chain picks one and the other signs nothing. A device
that finds the slot taken can only send the call named there (if it holds it). If the registry can't be read, nothing
is signed. Every action becomes two transactions (the reservation, then the call). A slot is per key, so a recovery's
new key at the same index starts with a free slot (0.12.1; 0.12.0's registry kept one slot per index, and a reservation
for the old key would have outlived the recovery). The registry on Robinhood Chain is
`0xd9f75599CAaE8eD8F7dAd216CB989C35F64c00F8` (upgrades only through the same 30-day timelock as the vault).

```js
new Agent({ ..., freshness: true })                          // default: finality "receipt", 2 blocks
new Agent({ ..., freshness: { finality: "safe" } })          // Python: freshness={"finality": "safe"}
```

`finality` (0.13.0) says when a reservation counts. The agent reads the slot at that point of the chain and sends only
once its own digest shows there:

| `finality` | Read at | Robinhood Chain, measured 12-09 | Trusts |
|---|---|---|---|
| `"receipt"` (default) | `confirmations` blocks below the head | seconds | the sequencer: it could still drop or reorder the reservation |
| `"safe"` | the chain's `safe` block: the batch is on the parent chain | 7 to 13 min | the parent chain not reorganising |
| `"finalized"` | the chain's `finalized` block | 14 to 20 min | nothing beyond the parent chain's finality |

Since 0.14.3 the slot at a past point is read from the registry's `Reserved` events up to that block, not with a state
read at that block: public Robinhood Chain RPCs keep only recent state, so `"safe"` and `"finalized"` used to fail
closed there. A slot is written once, so an event at or before the block is the reservation at that block. Events are
read from `fromBlock` (Python: `from_block`), the default registry's first block unless you pass another.
A reservation a reorg dropped never shows at that point, and another device's shows its own digest. Either way, and
after `timeoutMs` (5, 45 or 90 minutes by default), the call is not sent; sending again later sends the same call.
The deadline is a hard one (0.14.0): a slow RPC can't hold the wait past it, and a reading that comes back after it
doesn't count. `confirmations` must be a whole number (0 or more), `pollMs` and `timeoutMs` positive numbers; anything
else, including a number written as a string or `null`, is refused when the agent is made, never converted or rounded
(0.14.1: JS now matches Python here). Since 0.14.2 both languages also refuse `finality: null` and `confirmations`
above 2^53 − 1, and an empty settings object turns the mode on with the defaults in both.
High-value accounts should use `"safe"` or `"finalized"`.

**What this mode does not cover.** It's enforced by the signers that use it, not by the account or the vault, which
don't read the registry. A device that doesn't use it (an SDK before 0.12.0, another wallet) can sign without
reserving, so every signer of an account has to use it for the guarantee to hold. The fly.ai web app reserves the same
way since 2026-12-10, and keeps the unsigned call on fly.ai's server first, so another device can finish exactly that
call. Only enforcement in the account itself would close the gap for signers that don't take part; it isn't built.

**Storage.** The journal, the record and the phrase file are written atomically (0.13.0): a temporary file in the same
folder, flushed to disk, then renamed over the old one, so a crash leaves the old file or the new one, never half of
either. Since 0.14.0 each write uses its own temporary file, created exclusively, writes every byte (a short write is
continued), and ignores a failed folder flush only where the system can't flush a folder. That is a guarantee about this device's disk only. It can't tell a restored older copy of the folder from the
latest one; that's what fail-closed restoring and the registry are for.

`flyaiBackup()` keeps only the sealed record on fly.ai's server (it can't read it), and only the vault owner's wallet can
replace it: each upload is signed. Any other place works too: `backup` is just `{ save(blob), load() }`. If a backup is
set and fails, the signature never leaves the device. Command line: `flyai-agent-log agent record [--import … |
--restore | --trust]`.

**Quantum Accounts (account mode).** Instead of the shared vault, an agent can have a Quantum Account of its own: a
small contract (`QuantumAccount.sol`) that holds ETH, any token and NFTs directly and runs any transaction the agent's
wallet sends AND a one-time key signs. There's no deposit step, and a swap or a batch of payments is one signature.

```js
const agent = new Agent({ privateKey, phrase, store, account: { factory } });   // or FLYAI_ACCOUNT=1 / FLYAI_ACCOUNT_FACTORY
await agent.ready();                      // agent.vault.vault: the account's address, known before it exists
await agent.setupVault();                 // creates it with key #1 of the 24 words
await agent.pay("USDG", "5", "0x…");      // pay, withdraw, sendNft and swap all run from the account
await agent.execute([{ to, value, data }]);   // or any calls, batched, one signature
await agent.moveFromVault("FLYAI", "1000");  // bring what the shared vault holds over
```

- The account's address comes from the factory (CREATE2 from the owner's address), so funds can arrive before it
  exists. `flyai-agent-log/account` has the encoders, digests and `Accounts` for direct use.
- Account keys come from the same 24 words under their own domain (`"fly.ai QuantumAccount v1|"`), so they never
  share a secret with the vault's keys.
- A valid signature always uses its key, even when the calls fail or arrive after the deadline. The calls run all or
  nothing; `execute` then throws with `code: "calls-failed"` (or `"too-late"`) and the reason. A transaction sent with
  too little gas for its calls reverts instead, so gas estimates always cover them.
- One signing record covers both the vault's key chain and the account's.
- Gas: the agent's wallet sends and pays (about 280,000 gas for an `execute` with one transfer, 224,000 to create).
  The account can top it up: `execute([call.eth(agent.address, amount)])`.

**The log.** `recordTrade({ symbol, side, qty, usd, price, tx })` adds a line to the day's log, and `submitDay()` signs
yesterday over the agent's wallet and sends it to the validators. `logPublicKey()` gives the key for the agent's
ERC-8004 registration file (see [Steps](#steps)).

**Tools for LLM agents.** `agentTools(agent)` (Python: `agent_tools(agent)`) returns tool definitions with `name`,
`description` and `input_schema`, plus a `run(input)` each: `vault_status`, `vault_setup`, `vault_deposit`,
`vault_withdraw`, `wallet_send`, `swap`, `vault_resend_pending`, `log_trade`. Hand them to Claude's tool use, OpenAI tools, or an MCP server.

**Command line** (JSON out, keys from the environment):

```sh
flyai-agent-log agent status
flyai-agent-log agent setup
flyai-agent-log agent deposit  --token FLYAI --amount 250000
flyai-agent-log agent withdraw --token ETH --amount 0.01 [--to 0x…]
flyai-agent-log agent pay      --token USDG --amount 5 --to 0x…
flyai-agent-log agent send     --token ETH --amount 0.01 --to 0x…
flyai-agent-log agent swap     --from ETH --to USDG --amount 0.01 [--quote-only]
flyai-agent-log agent log      --symbol FLYAI --side buy --qty 100 --tx 0x…
flyai-agent-log agent submit   [--day YYYY-MM-DD]
```

Plus `send-nft`, `token`, `resend`, `recover`, `cancel-recovery`, `log-key` and `tools`.

**Claude Code.** [`SKILL.md`](SKILL.md) teaches Claude Code to use the agent. Copy it to
`.claude/skills/flyai-agent/SKILL.md` in your project (or `~/.claude/skills/flyai-agent/` for every project).

**Tests.** `agent-vectors.json` holds transactions signed by viem, an independent library. Both packages must give
the same addresses and raw transactions. The full flow (setup, deposits, withdrawals, a crash between signing and
sending, resending from the other language, an expired signed call) was run against a local fork of Robinhood Chain
with the live vault contract.

## API

| | |
|---|---|
| `POST /api/validate/agents` `{agent_id}` | register, or refresh the key |
| `GET /api/validate/agents/<id>` | key, wallets, bond, marks, free period, fee, recent days (with `incomplete`) |
| `POST /api/validate/agents/<id>/days` `{day, trades, root, message, signature}` | send a signed day |
| `GET /api/validate/agents/<id>/days/<YYYY-MM-DD>` | the day, its validation, `proof` into `day_root`, `anchor.tx` |
| `POST /api/validate/agents/<id>/evidence` `{day, trades, root, message, signature}` | a second signed log for a day: proven fraud (signed in, header `x-flyai-session`) |
| `POST /api/validate/agents/<id>/unbond` | the bond back to the owner (signed in as the owner) |
| `GET /api/validate/stats` | validators, logs checked, last anchored day, marks |

Errors are JSON `{ "error": "…" }`: 400 malformed or a bad signature, 402 the owner's balance is short (the bond, or
the fee after the free month), 403 the agent is banned, 409 that day was already sent, 429 slow down.

## Reviews

- **Pavlo Tvardovskyi ([@pipavlo82](https://github.com/pipavlo82)), Independent Security Review** of the ERC-8553
  one-time keys and this package's signer: an independent reproduction of the test vectors, a model of the key-chain
  and signing-record lifecycle, and a review of restoring records on another device, which led to the fail-closed rule
  in 0.11.0 (a restored record can resend a signed call, never sign a new one), to the optional reserve-then-sign
  mode in 0.12.0, to finality-aware reservations in 0.13.0, and to the hard deadline, checked settings and hardened
  writes in 0.14.0 (with reserve-then-sign in the fly.ai web app and a contract path that uses up a stuck call with its
  own signature). Reviews are scoped to what they ran; they are not an audit of deployed contracts.

MIT license.
