# EvidenceGraph — Agent Spend Review on Relate

An AI agent wants to spend money. Before any payment moves, EvidenceGraph checks the request against a **Relate graph**: who the vendor is, whether the evidence is real and distinct, and how much was already spent in the last 24 hours. It answers **ALLOW / REVIEW / BLOCK** and writes every decision into a SHA-256 hash-chained audit trail stored in the same graph.

Built for the [Relate by Neo4j Hackathon](https://relate.devpost.com/).

## Why a graph?

Spend review is a relationship problem, and Relate makes the checks native:

- **Evidence dedupe by construction.** Evidence nodes are `MERGE`d by ID, so citing the same invoice three times creates one node. Padding a request with duplicates cannot inflate the evidence count — the graph refuses to count it twice.
- **Content-level dedupe.** Two evidence IDs carrying the same content hash are caught by `count(DISTINCT e.hash)` in Cypher.
- **Vendor trust by traversal.** Badge status and prior BLOCK history come from walking `SpendRequest-[:PAYEE]->Vendor-[:HAS_BADGE]->Badge` and counting past decisions against that vendor.
- **Budget windows by query.** Rolling-24h spend is a Cypher aggregate over prior ALLOW decisions.
- **Audit chain in the graph.** Each `Decision` node links `[:PREV]` to the previous one and stores `sha256(prevHash | request | decision | reasons | ts)`. The chain is re-verified from the graph itself, and tampering with a stored decision breaks verification (covered by a test).

## Graph model

```
(Agent)-[:REQUESTED]->(SpendRequest)-[:PAYEE]->(Vendor)-[:HAS_BADGE]->(Badge)
(SpendRequest)-[:CITES]->(Evidence {id, hash, source})
(Decision)-[:FOR]->(SpendRequest)
(Decision)-[:PREV]->(Decision)
```

## Policy

Deterministic, integer minor units (cents) throughout:

| Rule | Outcome |
| --- | --- |
| Vendor badge revoked | BLOCK |
| Fewer than 2 distinct evidence items (by ID **and** content hash) | BLOCK |
| Amount > $50.00 (hard limit) | BLOCK |
| Amount > $2.00 (auto-limit) | REVIEW |
| Rolling 24h spend would exceed $20.00 | REVIEW |
| Unknown vendor, evidence padding, vendor with ≥3 prior blocks | REVIEW |
| Otherwise | ALLOW |

REVIEW decisions can be approved by the accountable owner signing the request intent hash with an **Ed25519** key; the gate verifies the signature before allowing (Node version, `src/owner.js`).

## Run it

Requirements: Node.js 18+.

```bash
npm install
npm test          # 16 tests: policy engine + Relate graph layer
npm run demo      # five scenarios end-to-end (add --json for machine-readable output)
```

Demo scenarios: legitimate purchase (ALLOW), evidence padding (BLOCK), bulk purchase with owner approval (REVIEW → ALLOW), revoked vendor (BLOCK), same-content hash padding (BLOCK). The demo ends by re-verifying the audit chain from the graph.

### Persistent store

The demo creates a **persistent Relate store** at `data/evidencegraph-store` (relative to the repo root; override with `RELATE_STORE=/path/to/store`, or pass `--memory` for an ephemeral run). The first run seeds vendors, records the five scenarios and writes the hash-chained audit trail into that store. Run `npm run demo` a second time: it reopens the same store, finds the persisted graph, re-derives the policy facts with Cypher and re-verifies the audit chain from disk — the decisions and hashes are identical across runs. Delete the `data/` directory to start from scratch. Tests always run against isolated in-memory stores.

## Browser demo (Relate WASM)

The same gate runs fully in the browser with `@relate/relate-wasm` — no server, no API key:

```bash
npm run build:web   # bundles web/app.js into docs/ with the .wasm engine
```

Open `docs/index.html` through any static file server, or use the hosted demo linked in the submission. The page seeds the graph, runs the five scenarios, verifies the audit chain, and gives judges a Cypher console against the live graph.

## Project layout

- `src/policy.js` — pure, deterministic policy engine (no I/O)
- `src/graph.js` — Relate layer: seeding, request recording, Cypher fact gathering, hash-chained decisions, chain verification, explanations
- `src/owner.js` — Ed25519 owner-approval signing/verification
- `src/demo.js` — CLI demo with five scenarios
- `test/` — `node:test` suites for policy and graph behavior (16 tests)
- `web/app.js` + `docs/` — browser demo on Relate WASM

## Relate capabilities used

Embedded Node client (`@relate/relate`, in-memory and file stores), Cypher with parameters, `MERGE` upserts, `count(DISTINCT …)`, `collect()`, time-window aggregates, multi-hop traversals; browser WASM build (`@relate/relate-wasm`) with the envelope parser. No LLM or paid service is required — judges need no API keys.

## Disclosure

New project built during the contest period (started 9 Dec 2026). The policy concepts (distinct-evidence counting, ALLOW/REVIEW/BLOCK, owner approval, hash-chained audit) reuse design ideas from the author's earlier SpendProof project; all code in this repository is new and written for Relate. AI coding assistance was used; the author reviewed and tested all code (16 passing tests).
