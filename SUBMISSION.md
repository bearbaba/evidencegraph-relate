# Devpost submission draft — Relate by Neo4j Hackathon

Deadline: Fri 11 Dec 2026 18:00 PST = Sat 12 Dec 2026 09:00 Asia/Saigon.
Contest: https://relate.devpost.com/ · Rules verified 09/12/2026 (Vietnam eligible; only embargoed/sanctioned regions excluded).

## Title
EvidenceGraph — Agent Spend Review on Relate

## Tagline
Before an AI agent spends, the graph checks the evidence.

## What it does
EvidenceGraph is a spend-review gate for AI agents. When an agent asks to pay a vendor, the gate derives every fact from a Relate graph — vendor badge status, distinct evidence IDs and content hashes, prior blocked requests, rolling-24h spend — and returns ALLOW, REVIEW, or BLOCK with explicit reasons. Every decision, including BLOCKs, is appended to a SHA-256 hash-chained audit trail stored as Decision nodes in the same graph, and the chain can be re-verified from the graph at any time. REVIEW decisions can be approved by the accountable owner signing the request intent hash with an Ed25519 key.

## How Relate is used (30-pt criterion)
- Embedded Node client `@relate/relate` and browser WASM build `@relate/relate-wasm` — the same Cypher runs in both.
- Evidence dedupe by construction: `MERGE (e:Evidence {id})` makes citing one invoice three times a single node; `count(DISTINCT e.hash)` catches same-content padding under different IDs.
- Vendor trust by traversal: `SpendRequest-[:PAYEE]->Vendor-[:HAS_BADGE]->Badge`, plus prior-BLOCK counting across decision history.
- Rolling-24h budget as a time-window Cypher aggregate over prior ALLOW decisions.
- Audit chain as graph structure: `Decision-[:PREV]->Decision` with stored hashes; verification recomputes the chain from graph data and detects tampering (test-covered).
- Judges can explore the live graph with their own Cypher in the hosted browser demo.

## How to run
```bash
npm install
npm test        # 16 tests
npm run demo    # five scenarios + audit-chain verification
npm run build:web  # browser demo into docs/
```
No API keys or paid services required.

## Demo
- Hosted browser demo (Relate WASM, runs the full gate in-page): https://bearbaba.github.io/evidencegraph-relate/  ← verify after Pages deploy
- Repository: https://github.com/bearbaba/evidencegraph-relate (topic: relate)
- Optional 2-minute video: screen-record the hosted demo + `npm run demo` output.

## Disclosure (required by rules)
- New project started 9 Dec 2026, inside the contest period.
- Reused own earlier work: policy design concepts from the author's SpendProof project (distinct-evidence counting, ALLOW/REVIEW/BLOCK, owner approval, hash-chained audit). All code in this repo is new, written for Relate.
- AI assistance: AI coding tools were used; all code was reviewed and is covered by 16 passing tests.
- Third-party: Relate (Apache-2.0) via `@relate/relate` and `@relate/relate-wasm`; esbuild (MIT) for bundling.

## Remaining steps before submit
1. Create GitHub repo `bearbaba/evidencegraph-relate` (public), push code, add topics `relate` + `relate-neo4j-hackathon`.
2. Enable GitHub Pages from `docs/` and verify the hosted demo loads (WASM + Cypher console).
3. Register on Devpost contest page (browser sign-in).
4. Submit: title, description above, repo link, demo link, setup instructions, capabilities/AI-use statement.
5. Optional: record ≤2-minute demo video and add link.
