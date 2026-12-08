# Test wallet (Next.js)

A wallet for Robinhood Chain that runs in the browser, built on `flyai-agent-log`. It doesn't need MetaMask or any
other wallet. It is a test app: use small amounts.

- **Holdings:** ETH and every token the wallet holds (found through the explorer, balances read from the chain). Add
  any token by its address.
- **NFTs:** ERC-721 and ERC-1155 with their images. Send one to any address.
- **Send:** ETH or any token, to any address.
- **Convert:** swap any two tokens through [Relay](https://relay.link). Every transaction in the route is checked before
  it's sent, as in the SDK.
- **Quantum Vault:** create or enter the 24 words, set the vault up, deposit, withdraw, or pay someone straight from
  the vault. Each withdrawal is signed with a post-quantum one-time key, and the journal makes sure no key signs twice.
- **Activity:** the wallet's recent transactions, linked to the explorer.

Every money move shows a summary first and only goes ahead on Confirm.

## Run it

```sh
cd examples/wallet
npm install
npm run dev        # http://localhost:3000
```

`npm run build` makes a static site in `out/` that you can host anywhere: there is no server.

## Keys

Create a new key or import one. It's encrypted with your password (PBKDF2-SHA256, 600,000 rounds, then AES-256-GCM)
and kept in this browser's `localStorage`. The vault's 24 words are encrypted the same way. Nothing is sent anywhere:
the app only talks to the chain's RPC, the explorer and Relay.

Back up the key and the words from **Settings**. Keeping both in one browser is convenient for testing, but it puts
the vault's two keys in one place. For real funds, keep the words offline and enter them only when you withdraw.

## Testing against a fork

```sh
anvil --fork-url https://rpc.mainnet.chain.robinhood.com --port 8547
```

Then open the app with `?rpc=http://127.0.0.1:8547`. The vault, sending and NFTs work on a fork as on the real chain.
Swaps need a freshly started fork: Relay prices each route from the live chain, so once the fork's pools are a few
minutes old some routes fail their minimum output. The app then says to get a new quote. The explorer shows the real
chain, so Activity and NFTs don't show what happened on the fork.

## How it's built

`app/page.jsx` is the whole app. It uses `Agent` from `flyai-agent-log/agent-core` (the browser build of the SDK's
agent, with `localStorageStore()` for its journal) and `newPhrase` from `flyai-agent-log/vault`. `lib/keystore.js`
encrypts the secrets and `lib/explorer.js` reads Blockscout.
