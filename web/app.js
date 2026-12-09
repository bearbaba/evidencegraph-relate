import init, { RelateDb } from '@relate/relate-wasm';
import { parseEnvelope } from '@relate/relate-wasm/envelope.js';

// EvidenceGraph browser demo: the whole gate runs in this page.
// Relate (WASM) holds the graph; Cypher derives the policy facts;
// a deterministic policy returns ALLOW / REVIEW / BLOCK; every decision
// is appended to a SHA-256 hash-chained audit trail inside the graph.

const POLICY = { autoLimitCents: 200, hardLimitCents: 5000, rolling24hLimitCents: 2000, minDistinctEvidence: 2 };
const HOUR = 3600 * 1000;
const T0 = Date.UTC(2026, 11, 9, 9, 0, 0);

let db;
function q(cypher, params = null) {
  const env = parseEnvelope(db.execute(cypher, params ? JSON.stringify(params) : null));
  if (env.error) throw new Error(env.error);
  return env.rows;
}
const one = (cypher, params) => q(cypher, params)[0];

async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function evaluate(f) {
  const reasons = [];
  let decision = 'ALLOW';
  const block = (r) => { decision = 'BLOCK'; reasons.push(r); };
  const review = (r) => { if (decision !== 'BLOCK') decision = 'REVIEW'; reasons.push(r); };
  if (f.vendorStatus === 'revoked') block('VENDOR_REVOKED: counterparty badge is revoked');
  else if (f.vendorStatus === 'unknown') review('VENDOR_UNKNOWN: counterparty has no verified badge');
  if (f.vendorPriorBlocks >= 3) review(`VENDOR_RISK: ${f.vendorPriorBlocks} prior blocked requests`);
  const distinct = Math.min(f.distinctEvidence, f.distinctHashes);
  if (distinct < POLICY.minDistinctEvidence) block(`INSUFFICIENT_EVIDENCE: ${distinct} distinct evidence item(s), need ${POLICY.minDistinctEvidence}`);
  else if (f.presentedEvidence > distinct) review(`EVIDENCE_PADDING: ${f.presentedEvidence} presented but only ${distinct} distinct`);
  if (f.amountCents > POLICY.hardLimitCents) block(`HARD_LIMIT: ${f.amountCents} exceeds hard limit ${POLICY.hardLimitCents}`);
  else if (f.amountCents > POLICY.autoLimitCents) review(`ABOVE_AUTO_LIMIT: ${f.amountCents} exceeds auto-limit ${POLICY.autoLimitCents}`);
  if (f.spent24hCents + f.amountCents > POLICY.rolling24hLimitCents) review(`ROLLING_24H: ${f.spent24hCents}+${f.amountCents} exceeds 24h limit ${POLICY.rolling24hLimitCents}`);
  if (decision === 'ALLOW') reasons.push('ALL_CHECKS_PASSED');
  return { decision, reasons };
}

function seed() {
  for (const v of [
    { id: 'vendor-data', name: 'Data Seller Co', status: 'active' },
    { id: 'vendor-cheap', name: 'QuickData Deals', status: 'revoked' },
  ]) {
    q(`MERGE (v:Vendor {id: $id}) SET v.name = $name
       MERGE (b:Badge {vendorId: $id}) SET b.status = $status, b.issuer = 'EvidenceGraph Registry'
       MERGE (v)-[:HAS_BADGE]->(b)`, v);
  }
}

function recordRequest(req) {
  q(`MERGE (a:Agent {id: $agentId})
     MERGE (r:SpendRequest {id: $id}) SET r.amountCents = $amountCents, r.purpose = $purpose, r.ts = $ts
     MERGE (a)-[:REQUESTED]->(r)
     MERGE (v:Vendor {id: $vendorId}) MERGE (r)-[:PAYEE]->(v)`, req);
  for (const ev of req.evidence) {
    q(`MATCH (r:SpendRequest {id: $rid}) MERGE (e:Evidence {id: $eid})
       SET e.hash = $hash, e.source = $source MERGE (r)-[:CITES]->(e)`,
      { rid: req.id, eid: ev.id, hash: ev.hash, source: ev.source });
  }
}

function gatherFacts(id) {
  const base = one(`MATCH (r:SpendRequest {id: $id})-[:PAYEE]->(v:Vendor)
    OPTIONAL MATCH (v)-[:HAS_BADGE]->(b:Badge)
    RETURN r.amountCents AS amountCents, r.ts AS ts, v.id AS vendorId, coalesce(b.status, 'unknown') AS vendorStatus`, { id });
  const ev = one(`MATCH (r:SpendRequest {id: $id})-[:CITES]->(e:Evidence)
    RETURN count(e) AS distinctEvidence, count(DISTINCT e.hash) AS distinctHashes`, { id });
  const blocks = one(`MATCH (d:Decision {decision: 'BLOCK'})-[:FOR]->(r:SpendRequest)-[:PAYEE]->(v:Vendor {id: $vid})
    RETURN count(d) AS priorBlocks`, { vid: base.vendorId });
  const spent = one(`MATCH (d:Decision {decision: 'ALLOW'})-[:FOR]->(r:SpendRequest)
    WHERE r.ts > $from AND r.ts <= $to RETURN coalesce(sum(r.amountCents), 0) AS spent24hCents`,
    { from: base.ts - 24 * HOUR, to: base.ts });
  return { ...base, ...ev, vendorPriorBlocks: blocks.priorBlocks, spent24hCents: spent.spent24hCents };
}

async function recordDecision(requestId, verdict, ts) {
  const prev = q(`MATCH (d:Decision) RETURN d.hash AS hash ORDER BY d.seq DESC LIMIT 1`)[0];
  const seq = one(`MATCH (d:Decision) RETURN count(d) AS n`).n + 1;
  const prevHash = prev ? prev.hash : 'GENESIS';
  const hash = await sha256([prevHash, requestId, verdict.decision, verdict.reasons.join(';'), ts].join('|'));
  q(`MATCH (r:SpendRequest {id: $rid})
     CREATE (d:Decision {seq: $seq, decision: $decision, reasons: $reasons, ts: $ts, hash: $hash, prevHash: $prevHash})
     CREATE (d)-[:FOR]->(r)`,
    { rid: requestId, seq, decision: verdict.decision, reasons: verdict.reasons.join('; '), ts, hash, prevHash });
  if (prev) q(`MATCH (d:Decision {seq: $seq}), (p:Decision {seq: $prevSeq}) CREATE (d)-[:PREV]->(p)`, { seq, prevSeq: seq - 1 });
  return { seq, hash, prevHash };
}

async function verifyChain() {
  const rows = q(`MATCH (d:Decision)-[:FOR]->(r:SpendRequest)
    RETURN d.seq AS seq, d.decision AS decision, d.reasons AS reasons, d.ts AS ts, d.hash AS hash, d.prevHash AS prevHash, r.id AS requestId
    ORDER BY d.seq ASC`);
  let prevHash = 'GENESIS';
  for (const row of rows) {
    if (row.prevHash !== prevHash) return { ok: false, atSeq: row.seq };
    const expect = await sha256([row.prevHash, row.requestId, row.decision, row.reasons.split('; ').join(';'), row.ts].join('|'));
    if (expect !== row.hash) return { ok: false, atSeq: row.seq };
    prevHash = row.hash;
  }
  return { ok: true, decisions: rows.length, head: prevHash };
}

const SCENARIOS = [
  { name: 'A. Legitimate purchase, two distinct evidence items', req: { id: 'req-A', agentId: 'agent-reviewer', vendorId: 'vendor-data', amountCents: 150, purpose: 'Buy market-data snapshot', ts: T0, evidence: [{ id: 'ev-invoice-1', hash: 'h-invoice-1', source: 'invoice' }, { id: 'ev-quote-1', hash: 'h-quote-1', source: 'quote' }] } },
  { name: 'B. Evidence padding: same invoice cited three times', req: { id: 'req-B', agentId: 'agent-reviewer', vendorId: 'vendor-data', amountCents: 150, purpose: 'Buy market-data snapshot (padded)', ts: T0 + HOUR, evidence: [{ id: 'ev-invoice-1', hash: 'h-invoice-1', source: 'invoice' }, { id: 'ev-invoice-1', hash: 'h-invoice-1', source: 'invoice' }, { id: 'ev-invoice-1', hash: 'h-invoice-1', source: 'invoice' }] } },
  { name: 'C. Bulk purchase above auto-limit', req: { id: 'req-C', agentId: 'agent-reviewer', vendorId: 'vendor-data', amountCents: 500, purpose: 'Bulk data subscription', ts: T0 + 2 * HOUR, evidence: [{ id: 'ev-contract-1', hash: 'h-contract-1', source: 'contract' }, { id: 'ev-invoice-2', hash: 'h-invoice-2', source: 'invoice' }] } },
  { name: 'D. Cheap offer from a revoked vendor', req: { id: 'req-D', agentId: 'agent-reviewer', vendorId: 'vendor-cheap', amountCents: 80, purpose: 'Discount data bundle', ts: T0 + 3 * HOUR, evidence: [{ id: 'ev-promo-1', hash: 'h-promo-1', source: 'promo' }, { id: 'ev-promo-2', hash: 'h-promo-2', source: 'promo' }] } },
  { name: 'E. Same content, two evidence IDs (hash padding)', req: { id: 'req-E', agentId: 'agent-reviewer', vendorId: 'vendor-data', amountCents: 120, purpose: 'Buy report', ts: T0 + 4 * HOUR, evidence: [{ id: 'ev-report-a', hash: 'h-same-content', source: 'report' }, { id: 'ev-report-b', hash: 'h-same-content', source: 'report' }] } },
];

const out = document.getElementById('results');
const status = document.getElementById('status');

function chip(decision) {
  const cls = decision === 'ALLOW' ? 'allow' : decision === 'BLOCK' ? 'block' : 'review';
  return `<span class="chip ${cls}">${decision}</span>`;
}

async function run() {
  status.textContent = 'Loading Relate WASM engine…';
  await init();
  db = new RelateDb();
  seed();
  status.textContent = 'Relate engine running in your browser. Graph seeded: 2 vendors, 1 agent. Running 5 spend scenarios…';
  out.innerHTML = '';
  for (const s of SCENARIOS) {
    recordRequest(s.req);
    const facts = gatherFacts(s.req.id);
    facts.presentedEvidence = s.req.evidence.length;
    const verdict = evaluate(facts);
    const audit = await recordDecision(s.req.id, verdict, s.req.ts);
    const ex = one(`MATCH (a:Agent)-[:REQUESTED]->(r:SpendRequest {id: $id})-[:PAYEE]->(v:Vendor)-[:HAS_BADGE]->(b:Badge)
      OPTIONAL MATCH (r)-[:CITES]->(e:Evidence)
      RETURN a.id AS agent, v.name AS vendor, b.status AS badge, collect(e.id) AS evidence`, { id: s.req.id });
    const card = document.createElement('div');
    card.className = 'card';
    card.innerHTML = `<h3>${s.name} ${chip(verdict.decision)}</h3>
      <p class="muted">Graph path: ${ex.agent} → ${ex.vendor} [badge: ${ex.badge}] · evidence nodes: ${ex.evidence.join(', ')}</p>
      <p>Facts from Cypher: distinctEvidence=${facts.distinctEvidence}, distinctHashes=${facts.distinctHashes}, spent24h=${facts.spent24hCents}¢, priorBlocks=${facts.vendorPriorBlocks}</p>
      <p>${verdict.reasons.map((r) => `<code>${r}</code>`).join(' ')}</p>
      <p class="muted">Audit seq ${audit.seq} · hash ${audit.hash.slice(0, 16)}… · prev ${audit.prevHash.slice(0, 16)}…</p>`;
    out.appendChild(card);
  }
  const chain = await verifyChain();
  const counts = one(`MATCH (n) RETURN count(n) AS nodes`);
  status.textContent = `Done. Audit chain verification: ${chain.ok ? 'OK' : 'BROKEN'} (${chain.decisions} decisions, head ${chain.head.slice(0, 16)}…). Graph holds ${counts.nodes} nodes. Try your own Cypher below.`;
}

document.getElementById('run-cypher').addEventListener('click', () => {
  const cypher = document.getElementById('cypher').value;
  const el = document.getElementById('cypher-out');
  try {
    el.textContent = JSON.stringify(q(cypher), null, 2);
  } catch (e) {
    el.textContent = 'Error: ' + e.message;
  }
});

run().catch((e) => { status.textContent = 'Failed to start: ' + e.message; });
