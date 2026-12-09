'use strict';
/**
 * EvidenceGraph demo: an AI agent asks to spend; the gate answers from the graph.
 * Run: npm run demo   (add --json for machine-readable output)
 *
 * The demo uses a PERSISTENT Relate store by default:
 *   data/evidencegraph-store   (override with RELATE_STORE=/path/to/store)
 * Run it twice: the first run seeds vendors, records the five scenarios and
 * writes the hash-chained audit trail; the second run reopens the same store,
 * finds the persisted graph, and re-verifies the audit chain from disk.
 * Use --memory for an ephemeral in-memory run instead.
 */
const fs = require('node:fs');
const path = require('node:path');
const { openGraph, seedVendors, recordRequest, gatherFacts, recordDecision, verifyChain, explain } = require('./graph');
const { evaluate } = require('./policy');
const { makeOwner, signIntent, verifyIntent } = require('./owner');

const HOUR = 3600 * 1000;
const T0 = Date.UTC(2026, 11, 9, 9, 0, 0);

const owner = makeOwner();
const useMemory = process.argv.includes('--memory');
const storePath = useMemory ? ':memory:' : (process.env.RELATE_STORE || path.join(__dirname, '..', 'data', 'evidencegraph-store'));
if (!useMemory) fs.mkdirSync(path.dirname(storePath), { recursive: true });
const { conn } = openGraph(storePath);

// Second run against the persistent store: prove the graph survived on disk
// by re-verifying the audit chain and re-deriving facts from persisted data.
const existing = conn.query('MATCH (r:SpendRequest) RETURN count(r) AS n').rows[0];
if (existing && existing.n > 0) {
  const chain = verifyChain(conn);
  const decisions = conn.query(
    `MATCH (d:Decision)-[:FOR]->(r:SpendRequest)
     RETURN d.seq AS seq, r.id AS requestId, d.decision AS decision, d.hash AS hash
     ORDER BY d.seq ASC`,
  ).rows;
  if (process.argv.includes('--json')) {
    console.log(JSON.stringify({ store: storePath, persisted: true, decisions, chain }, null, 2));
  } else {
    console.log(`\nPersistent store reopened: ${storePath}`);
    console.log(`Found ${existing.n} persisted spend requests from the previous run.`);
    for (const d of decisions) {
      const facts = gatherFacts(conn, d.requestId);
      console.log(`  seq=${d.seq} ${d.requestId}: ${d.decision} (distinctEvidence=${facts.distinctEvidence} distinctHashes=${facts.distinctHashes} vendor=${facts.vendorStatus}) hash=${d.hash.slice(0, 16)}…`);
    }
    console.log(`\nAudit chain verification from persisted graph: ${chain.ok ? 'OK' : 'BROKEN'} (${chain.decisions} decisions, head ${chain.head.slice(0, 16)}…)`);
    console.log('Delete the store directory to run the five scenarios from scratch.');
  }
  process.exit(0);
}

seedVendors(conn, [
  { id: 'vendor-data', name: 'Data Seller Co', badgeStatus: 'active' },
  { id: 'vendor-cheap', name: 'QuickData Deals', badgeStatus: 'revoked' },
  { id: 'vendor-new', name: 'Unverified Vendor', badgeStatus: 'unknown' },
]);

const scenarios = [
  {
    name: 'A. Legitimate purchase, two distinct evidence items',
    req: {
      id: 'req-A', agentId: 'agent-reviewer', vendorId: 'vendor-data', amountCents: 150,
      purpose: 'Buy market-data snapshot', ts: T0,
      evidence: [
        { id: 'ev-invoice-1', hash: 'h-invoice-1', source: 'invoice' },
        { id: 'ev-quote-1', hash: 'h-quote-1', source: 'quote' },
      ],
    },
  },
  {
    name: 'B. Evidence padding: same invoice cited three times',
    req: {
      id: 'req-B', agentId: 'agent-reviewer', vendorId: 'vendor-data', amountCents: 150,
      purpose: 'Buy market-data snapshot (padded)', ts: T0 + HOUR,
      evidence: [
        { id: 'ev-invoice-1', hash: 'h-invoice-1', source: 'invoice' },
        { id: 'ev-invoice-1', hash: 'h-invoice-1', source: 'invoice' },
        { id: 'ev-invoice-1', hash: 'h-invoice-1', source: 'invoice' },
      ],
    },
  },
  {
    name: 'C. Bulk purchase above auto-limit, owner approves',
    req: {
      id: 'req-C', agentId: 'agent-reviewer', vendorId: 'vendor-data', amountCents: 500,
      purpose: 'Bulk data subscription', ts: T0 + 2 * HOUR,
      evidence: [
        { id: 'ev-contract-1', hash: 'h-contract-1', source: 'contract' },
        { id: 'ev-invoice-2', hash: 'h-invoice-2', source: 'invoice' },
      ],
    },
    ownerApproves: true,
  },
  {
    name: 'D. Cheap offer from a revoked vendor',
    req: {
      id: 'req-D', agentId: 'agent-reviewer', vendorId: 'vendor-cheap', amountCents: 80,
      purpose: 'Discount data bundle', ts: T0 + 3 * HOUR,
      evidence: [
        { id: 'ev-promo-1', hash: 'h-promo-1', source: 'promo' },
        { id: 'ev-promo-2', hash: 'h-promo-2', source: 'promo' },
      ],
    },
  },
  {
    name: 'E. Same content, two evidence IDs (hash collision padding)',
    req: {
      id: 'req-E', agentId: 'agent-reviewer', vendorId: 'vendor-data', amountCents: 120,
      purpose: 'Buy report', ts: T0 + 4 * HOUR,
      evidence: [
        { id: 'ev-report-a', hash: 'h-same-content', source: 'report' },
        { id: 'ev-report-b', hash: 'h-same-content', source: 'report' },
      ],
    },
  },
];

const results = [];
for (const s of scenarios) {
  recordRequest(conn, s.req);
  const facts = gatherFacts(conn, s.req.id);
  facts.presentedEvidence = s.req.evidence.length;
  let verdict = evaluate(facts);
  let approvalNote = '';
  if (verdict.decision === 'REVIEW' && s.ownerApproves) {
    const approval = signIntent(owner, s.req);
    if (verifyIntent(owner.publicKey, s.req, approval)) {
      verdict = { decision: 'ALLOW', reasons: [...verdict.reasons, 'OWNER_APPROVED: Ed25519 signature verified'] };
      approvalNote = approval.intentHash.slice(0, 16) + '…';
    }
  }
  const audit = recordDecision(conn, s.req.id, verdict, s.req.ts, { approval: approvalNote });
  results.push({ scenario: s.name, request: s.req.id, facts, verdict, audit, explain: explain(conn, s.req.id) });
}

const chain = verifyChain(conn);

if (process.argv.includes('--json')) {
  console.log(JSON.stringify({ results, chain }, null, 2));
} else {
  for (const r of results) {
    console.log(`\n${r.scenario}`);
    console.log(`  facts: distinctEvidence=${r.facts.distinctEvidence} distinctHashes=${r.facts.distinctHashes} vendor=${r.facts.vendorStatus} spent24h=${r.facts.spent24hCents}`);
    console.log(`  decision: ${r.verdict.decision} — ${r.verdict.reasons.join(' | ')}`);
    console.log(`  audit: seq=${r.audit.seq} hash=${r.audit.hash.slice(0, 16)}… prev=${r.audit.prevHash.slice(0, 16)}…`);
    console.log(`  graph: ${r.explain.agent} -> ${r.explain.vendor} [badge ${r.explain.badge}] evidence: ${r.explain.evidence.join(', ')}`);
  }
  console.log(`\nAudit chain verification: ${chain.ok ? 'OK' : 'BROKEN'} (${chain.decisions} decisions, head ${chain.head.slice(0, 16)}…)`);
}
