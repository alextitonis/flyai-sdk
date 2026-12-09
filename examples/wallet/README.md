# Quantum Vault wallet (Next.js)

A wallet for Robinhood Chain where the wallet IS fly.ai's Quantum Vault. Everything you hold sits in the vault, and
moving it out needs two keys: this browser's key AND a post-quantum one-time signature from 24 words. It runs in the
browser on `flyai-agent-log`, and doesn't need MetaMask or any other wallet. It is a test app: use small amounts.

- **Vault:** what the vault holds, and the post-quantum key number in use.
- **Receive:** the address to send funds to. What arrives shows up as "Arrived, not protected yet", and one tap
  moves it into the vault. (The vault only credits deposits its owner makes, so funds land at the owner's address
  first.) Any token can be added by its address.
- **Send:** pays straight from the vault to any address, each payment signed with the next one-time key.
- **Convert:** takes tokens out of the vault, swaps them through [Relay](https://relay.link) (every transaction in the
  route checked first), and puts the result back, behind one confirm. If the swap fails, the tokens go straight back
  into the vault.
- **Activity** and **Settings** (back up the key and the words, lock, remove from this browser).

Every money move shows a summary first and only goes ahead on Confirm. A signed payment that wasn't mined is kept and
offered again ("Send again"): a one-time key never signs two different payments.

Rules of the vault, shown in the app: until the vault holds 200,000 FLYAI only FLYAI can go in, then ETH and any other
token too. A little ETH stays outside the vault to pay gas (the app keeps enough for about 10 withdrawals, from the
chain's gas price) and won't sign a payment it can't send. NFTs can't go in the vault yet.

## Run it

```sh
cd examples/wallet
npm install
npm run dev        # http://localhost:3000
```

`npm run build` makes a static site in `out/` that you can host anywhere: there is no server.

## Restoring on another device

A vault restored in a new browser doesn't know whether its current one-time key already signed something on the old
device that never reached the chain. Signing something else with that key could let someone forge a third, so the
wallet won't sign until it knows (ERC-8553, "Lost signer state"). It shows three ways out:

- **Restore from the fly.ai backup.** Before any payment leaves a browser, the wallet copies its signing record,
  sealed with the 24 words, to fly.ai's server (fly.ai can't read it; only the vault's own key can replace it). A
  restored browser loads it on its own.
- **Paste the record** from Settings on the other device.
- **Trust the key**, only if you're sure no other device signed anything that wasn't sent, or **start a recovery**.

If the fly.ai backup can't be reached, Settings says so and shows the record to copy by hand.

## Keys

**Create a vault** makes a key and 24 words. **Restore a vault** takes both back. They're encrypted with your password
(PBKDF2-SHA256, 600,000 rounds, then AES-256-GCM) and kept in this browser's `localStorage`. Neither is ever sent
anywhere: the app talks to the chain's RPC, the explorer, Relay, and fly.ai's server for the sealed signing record.

Back both up from **Settings**: you need both to take anything out. Keeping both in one browser is convenient for
testing, but it puts the vault's two keys in one place.

## Testing against a fork

```sh
anvil --fork-url https://rpc.mainnet.chain.robinhood.com --port 8547
```

Then open the app with `?rpc=http://127.0.0.1:8547`. Mine one block first (`cast rpc evm_mine`), or a fresh fork
rejects calls. Setup, receiving, protecting, sending and recovery work on a fork as on the real chain. Swaps need a
freshly started fork: Relay prices each route from the live chain, so once the fork's pools are a few minutes old some
routes fail (the app then puts the tokens back). Anvil's default gas price is about 50 times Robinhood Chain's, so give
the address more ETH than you would on the real chain. The explorer shows the real chain, so Activity doesn't show
what happened on the fork.

## How it's built

`app/page.jsx` is the whole app. It uses `Agent` from `flyai-agent-log/agent-core` (the browser build of the SDK's
agent, with `localStorageStore()` for its one-time-key journal) and `newPhrase` from `flyai-agent-log/vault`.
`lib/keystore.js` encrypts the secrets and `lib/explorer.js` reads Blockscout.
