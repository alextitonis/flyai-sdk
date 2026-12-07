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
OpenTimestamps library; none of them is fly.ai's. `verify.py` checks:

1. every attestation: its canonical message, that its trade lines hash to the signed root, and its ML-DSA-65 signature;
2. the day tree: every leaf recomputed from the messages, the root, and every published proof;
3. the anchor: the transaction is `post(20791, root, 24)` to FlyLogRoots and succeeded, and `rootOf(20791)` returns the root;
4. Bitcoin: the stamped file names the root and the contract, the `.ots` proof commits to that file, and its Bitcoin
   attestation's merkle root is the one in block 979011's header, whose double SHA-256 is the block hash.

Rewrite any of it yourself: the formats are in the ERC (ethereum/ERCs PR 2319).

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
