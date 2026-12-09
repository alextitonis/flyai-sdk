# Quantum Account wallet (Next.js)

A post-quantum wallet for Robinhood Chain that runs in the browser, built on `flyai-agent-log`. No MetaMask or other
wallet needed. It is a test app: use small amounts.

Your wallet is a **Quantum Account**: a contract of your own (`QuantumAccount.sol`) that holds ETH, any token and NFTs
directly. Every transaction from it needs two keys: this browser's key AND a post-quantum one-time signature from your
24 words. Someone who breaks the browser's key still can't move anything.

- **Account:** what the account holds, and which one-time key is next.
- **Receive:** the account's address. It's known before the account exists (the factory deploys it at a CREATE2
  address), so funds and NFTs can arrive first. What arrives is protected at once: no deposit step.
- **Send:** ETH or any token, from the account, one signature.
- **NFTs:** ERC-721 and ERC-1155 with their images; send any of them, one signature.
- **Convert:** a swap through [Relay](https://relay.link), run from the account in one transaction (approve and swap
  together), every call checked first.
- **Old vault:** if the shared Quantum Vault still holds something for this key, one button moves it into the account.
- **Activity** and **Settings** (back up the key and the words, the signing record, lock, remove from this browser).

Every transaction shows a summary first and only goes ahead on Confirm. A valid signature always uses its one-time key,
even if the transaction's calls fail; the calls run all or nothing, so nothing half-happens.

## Gas

The browser's key (the "signer") sends each transaction and pays its gas; the account holds the funds. To start, send
the signer a little ETH (0.001 ETH is plenty for many transactions). Later, the account can top the signer up with one
signature.

## Run it

```sh
cd examples/wallet
npm install
npm run dev        # http://localhost:3000
```

`npm run build` makes a static site in `out/` that you can host anywhere: there is no server.

It uses the Quantum Account factory on Robinhood Chain (`0x29eb567e01fA5b0b769a350a89ed1203dE552B99`); `?factory=0x…` points it at another one (a test network).

## Restoring on another device

A browser restored from the key and the 24 words doesn't know whether the current one-time key already signed something
on the old device that never reached the chain. Signing something else with that key could let someone forge a third,
so it won't sign until it knows (ERC-8553, "Lost signer state"). Ways out:

- **The fly.ai backup.** Before any transaction leaves a browser, the wallet copies its signing record, sealed with the
  24 words, to fly.ai's server (fly.ai can't read it; only your key can replace it). A restored browser loads it.
- **Load the record** from Settings on the other device.
- **Trust the key**, only if you're sure no other device signed anything that wasn't sent, or **start a recovery**.

## Keys

**Create an account** makes a key and 24 words; **Restore an account** takes both back. They're encrypted with your
password (PBKDF2-SHA256, 600,000 rounds, then AES-256-GCM) and kept in this browser's `localStorage`. Neither is ever
sent anywhere: the app talks to the chain's RPC, the explorer, Relay, and fly.ai's server for the sealed signing record.

Back both up from **Settings**: every transaction needs both.

## Testing against a fork

```sh
anvil --fork-url https://rpc.mainnet.chain.robinhood.com --port 8547
cast rpc evm_mine --rpc-url http://127.0.0.1:8547           # a fresh fork rejects calls until its first block
forge script script/DeployQuantumAccount.s.sol --rpc-url http://127.0.0.1:8547 --broadcast --private-key <anvil key>
```

(the script is in `flytrade/contracts`). Then open the app with `?rpc=http://127.0.0.1:8547&factory=<factory>&nobackup=1`
(`nobackup` keeps test records off fly.ai's server). Creating, receiving, sending, NFTs, moving from the vault and
recovery work on a fork as on the real chain. Swaps need a freshly started fork (Relay prices routes from the live
chain), and the explorer shows the real chain, so the NFT and Activity tabs don't show what happened on the fork.

## How it's built

`app/page.jsx` is the whole app. It uses `Agent` from `flyai-agent-log/agent-core` in account mode (with
`localStorageStore()` for its one-time-key journal), `call` from `flyai-agent-log/account`, and `newPhrase` / `Vault`
from `flyai-agent-log/vault`. `lib/keystore.js` encrypts the secrets and `lib/explorer.js` reads Blockscout.
