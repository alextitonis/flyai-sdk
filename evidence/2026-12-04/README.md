# Evidence: 2026-12-04, verifiable offline

One full day of the ERC-8547 reference deployment (fly.ai's Trader Flies on Robinhood Chain), frozen so it can be
checked without fly.ai's SDK, servers or validators. Pinned 2026-12-07.

| File | What it is |
|---|---|
| `attestations.json` | all 24 signed logs of the day: trade lines, `root`, the signed `message`, ML-DSA-65 `signature`, `public_key` |
| `day-tree.json` | the day's Merkle tree (`pq-leaf-v1`: leaf = keccak256(0x00 ‖ utf8(message))), its root and each log's proof |
| `anchor/tx.json`, `anchor/receipt.json`, `anchor/block.json` | the FlyLogRoots `post(day, root, count)` transaction, its receipt and its block (Robinhood Chain, 4663) |
| `anchor/rootOf-call.json` | `rootOf(20791)` read from FlyLogRoots `0xD730…44E1` at a pinned block |
| `bitcoin/2026-12-04.txt`, `bitcoin/2026-12-04.txt.ots` | the stamped file naming the root, and its OpenTimestamps proof |
| `bitcoin/block-979011.header.hex`, `bitcoin/block-979011.json` | the Bitcoin block header the proof ends in |
| `verify.py` | an offline checker that uses no fly.ai code |
| `SHA256SUMS` | SHA-256 of every file above |

## Check it

```sh
pip install pycryptodome dilithium-py opentimestamps
python verify.py
```

Keccak-256 comes from pycryptodome, ML-DSA-65 (FIPS 204) from dilithium-py and the proof format from the
OpenTimestamps library; none of them is fly.ai's. RLP and secp256k1 sender recovery are written out in the script.
`verify.py` runs 119 checks and passes only if all 119 ran, each under its own name, and passed:

0. `SHA256SUMS` lists exactly this package's files, every data file matches it, and the stamped file still has LF
   line endings;
1. every attestation: its canonical message, that its trade lines hash to the signed root, and its ML-DSA-65 signature;
2. the day tree: its leaf format (`pq-leaf-v1`), every leaf recomputed from the messages in the published (fly-id)
   order, the root, and every published proof, including that its left/right flags fit the leaf's position;
3. the anchor: every RPC field has its JSON type and EIP-1474 encoding (`0x0`, never `0x00`; `4663`, never
   `4663.0`); the signed EIP-1559 transaction re-encodes to its hash and recovers its sender (low `s`, parity 0 or 1,
   `v` = `yParity`); it is `post(20791, root, 24)` to FlyLogRoots and succeeded in the pinned block, with receipt,
   transaction and block agreeing; the receipt's `Posted(day, root, flies)` event has this day, root and count at the
   pinned log index, transaction index and block, and the receipt bloom is exactly the bloom of its logs;
   `rootOf(20791)`, read from the pinned contract at the pinned block, returns the root;
4. Bitcoin: the stamped file names the root and the contract, the `.ots` proof (read to its last byte) commits to that
   file, and its Bitcoin attestation's merkle root is the one in block 979011's header, whose double SHA-256 is the
   pinned block hash and meets its proof-of-work target.

A missing library, an unreadable or malformed file or a wrong JSON type is that check's failure, never a skip or a
crash. The values the package claims
(chain, contract, transaction, block, log index, `rootOf` block, Bitcoin block) are in `PINNED` at the top of the
script: those are what to re-read from the chains.

Get the files with `git clone` or GitHub's raw files. `.gitattributes` keeps them byte-exact; a copy that turns LF into
CRLF changes the stamped file's hash, and `verify.py` says so.

Rewrite any of it yourself: the formats are in the ERC (ethereum/ERCs PR 2319).

### History

The first `verify.py` (commit `ce98c4e`) ran 107 checks. pipavlo82's independent audit of that commit
([erc8373-independent-review](https://github.com/pipavlo82/erc8373-independent-review/tree/b33f970b6f348574df0257e498dde9067b6ca18d/erc8547-real-world-evidence-audit-ce98c4e-20261207))
found that it accepted eight changes: proof table order, the leaf-version label, the event's day topic, log index and
root data, the transaction nonce, and the `rootOf` call's block and target. It also found that the script printed
`all ok` after 105 checks when OpenTimestamps' `pycryptodomex` was missing, and that a trailing byte on the `.ots` file
crashed it. `dd70b89` (115 checks) rejected each of these by a named check.

His follow-up audit of `dd70b89`
([erc8547-publisher-repair-dd70b89-followup](https://github.com/pipavlo82/erc8373-independent-review/tree/2c32cec87da8994b1e51777e0380228aad413852/erc8547-publisher-repair-dd70b89-followup-20261207))
confirmed those fixes and found the rest: some malformed inputs (a missing `input`, a malformed chain id, a truncated
`tx.json`) raised instead of failing a check; non-canonical or mistyped values (`0x00`, `4663.0`, `removed: 0`, a `v`
that contradicts `yParity`) were accepted; the event's transaction index and block, the receipt type and extra bloom
bits were not compared; the recovery helper accepted parity 2, an `r` off the curve and a short digest on its own;
and the count of checks could not show that names were unique or that `SHA256SUMS` had every row. The current script
fails each of these by a named check. The data files are unchanged since `ce98c4e`.

What no script can check about itself: that it is the published one. A changed `verify.py` can print anything, so pin
it from outside (its commit, or its SHA-256 in `SHA256SUMS`) and compare the run's check names with a known-good run.

## What offline can't prove

- That `anchor/*.json` are the chain's: read the transaction, receipt and `rootOf(20791)` again from any Robinhood Chain
  RPC and compare.
- That block 979011 is in the Bitcoin chain: compare its hash with any Bitcoin node or explorer, or run
  `ots verify bitcoin/2026-12-04.txt.ots` against your own node.
- Completeness: this day's flies were not checked against an outside activity source (their report says `unknown`).
- Past key authority: the keys come from fly.ai's records, not an ERC-8373 binding, so action-time and anchor-time
  authority are `unknown` under the ERC.

## Format notes

This deployment predates the ERC's message format. Its message is
`{"v":1,"kind":"fly.ai trade log","fly":<n>,"day":"YYYY-MM-DD","trades":<count>,"root":"0x…"}` and its lines are
`time|symbol|side|qty|usd|price|tx|tag`. An empty day's root here is `leaf(utf8("fly.ai empty day"))`, not the ERC's
`EMPTY_ROOT`; no day in this package is empty. Days from 2026-12-06 in the validated tree use `pq-leaf-v2`, and lines
from 2026-12-08 also name the chain and token.
