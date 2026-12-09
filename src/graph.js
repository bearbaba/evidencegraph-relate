'use strict';
/**
 * Relate graph layer for EvidenceGraph.
 *
 * Graph model:
 *   (Agent)-[:REQUESTED]->(SpendRequest)-[:PAYEE]->(Vendor)-[:HAS_BADGE]->(Badge)
 *   (SpendRequest)-[:CITES]->(Evidence {id, hash, source})
 *   (Decision)-[:FOR]->(SpendRequest), (Decision)-[:PREV]->(Decision)  (hash chain)
 *
 * Every fact the policy engine needs is derived with Cypher over this graph:
 * distinct evidence IDs/hashes, vendor badge status, prior blocks, 24h spend.
 */
const crypto = require('node:crypto');
const { Database } = require('@relate/relate');

function sha256(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function openGraph(store = ':memory:') {
  const db = Database.open(store);
  const conn = db.connect();
  return { db, conn };
}

function seedVendors(conn, vendors) {
  for (const v of vendors) {
    conn.query(
      `MERGE (v:Vendor {id: $id})
       SET v.name = $name
       MERGE (b:Badge {vendorId: $id})
       SET b.status = $status, b.issuer = $issuer
       MERGE (v)-[:HAS_BADGE]->(b)`,
      { id: v.id, name: v.name, status: v.badgeStatus, issuer: v.issuer || 'EvidenceGraph Registry' },
    );
  }
}

/**
 * Record a spend request and its evidence citations.
 * Evidence nodes are MERGEd by id, so citing the same evidence twice
 * creates one node — the graph itself performs the dedupe the policy needs.
 */
function recordRequest(conn, req) {
  conn.query(
    `MERGE (a:Agent {id: $agentId})
     MERGE (r:SpendRequest {id: $id})
     SET r.amountCents = $amountCents, r.purpose = $purpose, r.ts = $ts
     MERGE (a)-[:REQUESTED]->(r)
     MERGE (v:Vendor {id: $vendorId})
     MERGE (r)-[:PAYEE]->(v)`,
    { agentId: req.agentId, id: req.id, amountCents: req.amountCents, purpose: req.purpose, ts: req.ts, vendorId: req.vendorId },
  );
  for (const ev of req.evidence) {
    conn.query(
      `MATCH (r:SpendRequest {id: $rid})
       MERGE (e:Evidence {id: $eid})
       SET e.hash = $hash, e.source = $source
       MERGE (r)-[:CITES]->(e)`,
      { rid: req.id, eid: ev.id, hash: ev.hash, source: ev.source },
    );
  }
}

/** Derive every policy fact for a request with Cypher. */
function gatherFacts(conn, requestId) {
  const one = (cypher, params) => conn.query(cypher, params).rows[0];

  const base = one(
    `MATCH (r:SpendRequest {id: $id})-[:PAYEE]->(v:Vendor)
     OPTIONAL MATCH (v)-[:HAS_BADGE]->(b:Badge)
     RETURN r.amountCents AS amountCents, r.ts AS ts, v.id AS vendorId,
            coalesce(b.status, 'unknown') AS vendorStatus`,
    { id: requestId },
  );

  const ev = one(
    `MATCH (r:SpendRequest {id: $id})-[:CITES]->(e:Evidence)
     RETURN count(e) AS distinctEvidence, count(DISTINCT e.hash) AS distinctHashes`,
    { id: requestId },
  );

  const blocks = one(
    `MATCH (d:Decision {decision: 'BLOCK'})-[:FOR]->(r:SpendRequest)-[:PAYEE]->(v:Vendor {id: $vid})
     RETURN count(d) AS priorBlocks`,
    { vid: base.vendorId },
  );

  const spent = one(
    `MATCH (d:Decision {decision: 'ALLOW'})-[:FOR]->(r:SpendRequest)
     WHERE r.ts > $from AND r.ts <= $to
     RETURN coalesce(sum(r.amountCents), 0) AS spent24hCents`,
    { from: base.ts - 24 * 3600 * 1000, to: base.ts },
  );

  return {
    amountCents: base.amountCents,
    vendorStatus: base.vendorStatus,
    vendorPriorBlocks: blocks.priorBlocks,
    distinctEvidence: ev.distinctEvidence,
    distinctHashes: ev.distinctHashes,
    spent24hCents: spent.spent24hCents,
  };
}

/**
 * Persist a decision as a hash-chained audit node.
 * hash = sha256(prevHash | requestId | decision | reasons | ts)
 */
function recordDecision(conn, requestId, verdict, ts, extra = {}) {
  const prev = conn.query(
    `MATCH (d:Decision) RETURN d.hash AS hash ORDER BY d.seq DESC LIMIT 1`,
  ).rows[0];
  const seqRow = conn.query(`MATCH (d:Decision) RETURN count(d) AS n`).rows[0];
  const prevHash = prev ? prev.hash : 'GENESIS';
  const seq = seqRow.n + 1;
  const hash = sha256([prevHash, requestId, verdict.decision, verdict.reasons.join(';'), ts].join('|'));
  conn.query(
    `MATCH (r:SpendRequest {id: $rid})
     CREATE (d:Decision {seq: $seq, decision: $decision, reasons: $reasons, ts: $ts,
                          hash: $hash, prevHash: $prevHash, approval: $approval})
     CREATE (d)-[:FOR]->(r)`,
    {
      rid: requestId, seq, decision: verdict.decision, reasons: verdict.reasons.join('; '),
      ts, hash, prevHash, approval: extra.approval || '',
    },
  );
  if (prev) {
    conn.query(
      `MATCH (d:Decision {seq: $seq}), (p:Decision {seq: $prevSeq}) CREATE (d)-[:PREV]->(p)`,
      { seq, prevSeq: seq - 1 },
    );
  }
  return { seq, hash, prevHash };
}

/** Recompute the whole audit chain from the graph; true iff intact. */
function verifyChain(conn) {
  const rows = conn.query(
    `MATCH (d:Decision)-[:FOR]->(r:SpendRequest)
     RETURN d.seq AS seq, d.decision AS decision, d.reasons AS reasons, d.ts AS ts,
            d.hash AS hash, d.prevHash AS prevHash, r.id AS requestId
     ORDER BY d.seq ASC`,
  ).rows;
  let prevHash = 'GENESIS';
  for (const row of rows) {
    if (row.prevHash !== prevHash) return { ok: false, atSeq: row.seq, why: 'prevHash mismatch' };
    const expect = sha256([row.prevHash, row.requestId, row.decision, row.reasons.split('; ').join(';'), row.ts].join('|'));
    if (expect !== row.hash) return { ok: false, atSeq: row.seq, why: 'hash mismatch' };
    prevHash = row.hash;
  }
  return { ok: true, decisions: rows.length, head: prevHash };
}

/** Graph-shaped explanation: the evidence and vendor paths behind a decision. */
function explain(conn, requestId) {
  return conn.query(
    `MATCH (a:Agent)-[:REQUESTED]->(r:SpendRequest {id: $id})-[:PAYEE]->(v:Vendor)-[:HAS_BADGE]->(b:Badge)
     OPTIONAL MATCH (r)-[:CITES]->(e:Evidence)
     RETURN a.id AS agent, v.name AS vendor, b.status AS badge,
            collect(e.id + ' [' + e.source + ']') AS evidence`,
    { id: requestId },
  ).rows[0];
}

module.exports = { openGraph, seedVendors, recordRequest, gatherFacts, recordDecision, verifyChain, explain, sha256 };
