'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { openGraph, seedVendors, recordRequest, gatherFacts, recordDecision, verifyChain, explain } = require('../src/graph');
const { evaluate } = require('../src/policy');
const { makeOwner, signIntent, verifyIntent, intentHash } = require('../src/owner');

const HOUR = 3600 * 1000;
const T0 = Date.UTC(2026, 11, 9, 9, 0, 0);

function freshGraph() {
  const { conn } = openGraph(':memory:');
  seedVendors(conn, [
    { id: 'v-good', name: 'Good Vendor', badgeStatus: 'active' },
    { id: 'v-bad', name: 'Revoked Vendor', badgeStatus: 'revoked' },
  ]);
  return conn;
}

test('graph dedupes evidence cited three times into one node', () => {
  const conn = freshGraph();
  recordRequest(conn, {
    id: 'r1', agentId: 'a1', vendorId: 'v-good', amountCents: 100, purpose: 'x', ts: T0,
    evidence: [
      { id: 'e1', hash: 'h1', source: 'invoice' },
      { id: 'e1', hash: 'h1', source: 'invoice' },
      { id: 'e1', hash: 'h1', source: 'invoice' },
    ],
  });
  const facts = gatherFacts(conn, 'r1');
  assert.equal(facts.distinctEvidence, 1);
  assert.equal(facts.distinctHashes, 1);
});

test('distinct hashes counted separately from distinct IDs', () => {
  const conn = freshGraph();
  recordRequest(conn, {
    id: 'r2', agentId: 'a1', vendorId: 'v-good', amountCents: 100, purpose: 'x', ts: T0,
    evidence: [
      { id: 'e1', hash: 'same', source: 'report' },
      { id: 'e2', hash: 'same', source: 'report' },
    ],
  });
  const facts = gatherFacts(conn, 'r2');
  assert.equal(facts.distinctEvidence, 2);
  assert.equal(facts.distinctHashes, 1);
});

test('vendor badge status and prior blocks come from graph traversal', () => {
  const conn = freshGraph();
  recordRequest(conn, {
    id: 'r3', agentId: 'a1', vendorId: 'v-bad', amountCents: 100, purpose: 'x', ts: T0,
    evidence: [{ id: 'e1', hash: 'h1', source: 's' }, { id: 'e2', hash: 'h2', source: 's' }],
  });
  const facts = gatherFacts(conn, 'r3');
  assert.equal(facts.vendorStatus, 'revoked');
  assert.equal(facts.vendorPriorBlocks, 0);
  recordDecision(conn, 'r3', evaluate({ ...facts, presentedEvidence: 2 }), T0);
  recordRequest(conn, {
    id: 'r4', agentId: 'a1', vendorId: 'v-bad', amountCents: 100, purpose: 'y', ts: T0 + HOUR,
    evidence: [{ id: 'e3', hash: 'h3', source: 's' }, { id: 'e4', hash: 'h4', source: 's' }],
  });
  assert.equal(gatherFacts(conn, 'r4').vendorPriorBlocks, 1);
});

test('rolling 24h spend sums only prior ALLOW decisions inside the window', () => {
  const conn = freshGraph();
  const mk = (id, ts, amountCents) => recordRequest(conn, {
    id, agentId: 'a1', vendorId: 'v-good', amountCents, purpose: 'x', ts,
    evidence: [{ id: id + '-e1', hash: id + 'h1', source: 's' }, { id: id + '-e2', hash: id + 'h2', source: 's' }],
  });
  mk('old', T0 - 25 * HOUR, 900); // outside window
  recordDecision(conn, 'old', { decision: 'ALLOW', reasons: ['ALL_CHECKS_PASSED'] }, T0 - 25 * HOUR);
  mk('recent', T0 - HOUR, 300);
  recordDecision(conn, 'recent', { decision: 'ALLOW', reasons: ['ALL_CHECKS_PASSED'] }, T0 - HOUR);
  mk('blocked', T0 - HOUR, 700);
  recordDecision(conn, 'blocked', { decision: 'BLOCK', reasons: ['HARD_LIMIT'] }, T0 - HOUR);
  mk('now', T0, 100);
  assert.equal(gatherFacts(conn, 'now').spent24hCents, 300);
});

test('audit hash chain verifies and detects tampering', () => {
  const conn = freshGraph();
  recordRequest(conn, {
    id: 'r5', agentId: 'a1', vendorId: 'v-good', amountCents: 100, purpose: 'x', ts: T0,
    evidence: [{ id: 'e1', hash: 'h1', source: 's' }, { id: 'e2', hash: 'h2', source: 's' }],
  });
  recordDecision(conn, 'r5', { decision: 'ALLOW', reasons: ['ALL_CHECKS_PASSED'] }, T0);
  recordRequest(conn, {
    id: 'r6', agentId: 'a1', vendorId: 'v-good', amountCents: 100, purpose: 'y', ts: T0 + HOUR,
    evidence: [{ id: 'e3', hash: 'h3', source: 's' }, { id: 'e4', hash: 'h4', source: 's' }],
  });
  recordDecision(conn, 'r6', { decision: 'REVIEW', reasons: ['ABOVE_AUTO_LIMIT'] }, T0 + HOUR);
  assert.equal(verifyChain(conn).ok, true);
  conn.query(`MATCH (d:Decision {seq: 1}) SET d.decision = 'BLOCK'`);
  assert.equal(verifyChain(conn).ok, false);
});

test('owner Ed25519 approval verifies only for the exact intent', () => {
  const owner = makeOwner();
  const req = {
    id: 'r7', agentId: 'a1', vendorId: 'v-good', amountCents: 500, purpose: 'x', ts: T0,
    evidence: [{ id: 'e1', hash: 'h1', source: 's' }, { id: 'e2', hash: 'h2', source: 's' }],
  };
  const approval = signIntent(owner, req);
  assert.equal(verifyIntent(owner.publicKey, req, approval), true);
  assert.equal(verifyIntent(owner.publicKey, { ...req, amountCents: 501 }, approval), false);
  assert.equal(approval.intentHash, intentHash(req));
});

test('explain returns the agent-vendor-evidence path', () => {
  const conn = freshGraph();
  recordRequest(conn, {
    id: 'r8', agentId: 'agent-x', vendorId: 'v-good', amountCents: 100, purpose: 'x', ts: T0,
    evidence: [{ id: 'e1', hash: 'h1', source: 'invoice' }, { id: 'e2', hash: 'h2', source: 'quote' }],
  });
  const ex = explain(conn, 'r8');
  assert.equal(ex.agent, 'agent-x');
  assert.equal(ex.badge, 'active');
  assert.equal(ex.evidence.length, 2);
});
