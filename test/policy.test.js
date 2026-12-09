'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { evaluate, DEFAULT_POLICY } = require('../src/policy');

const base = {
  amountCents: 150, presentedEvidence: 2, distinctEvidence: 2, distinctHashes: 2,
  vendorStatus: 'active', vendorPriorBlocks: 0, spent24hCents: 0,
};

test('clean small purchase allows', () => {
  assert.equal(evaluate(base).decision, 'ALLOW');
});

test('revoked vendor blocks even with good evidence', () => {
  const v = evaluate({ ...base, vendorStatus: 'revoked' });
  assert.equal(v.decision, 'BLOCK');
  assert.match(v.reasons.join(), /VENDOR_REVOKED/);
});

test('unknown vendor needs review', () => {
  assert.equal(evaluate({ ...base, vendorStatus: 'unknown' }).decision, 'REVIEW');
});

test('duplicate evidence padding blocks when distinct evidence is insufficient', () => {
  const v = evaluate({ ...base, presentedEvidence: 3, distinctEvidence: 1, distinctHashes: 1 });
  assert.equal(v.decision, 'BLOCK');
  assert.match(v.reasons.join(), /INSUFFICIENT_EVIDENCE/);
});

test('same content under two IDs does not count as two evidence items', () => {
  const v = evaluate({ ...base, presentedEvidence: 2, distinctEvidence: 2, distinctHashes: 1 });
  assert.equal(v.decision, 'BLOCK');
});

test('padding with enough distinct evidence still flags review', () => {
  const v = evaluate({ ...base, presentedEvidence: 4, distinctEvidence: 3, distinctHashes: 3 });
  assert.equal(v.decision, 'REVIEW');
  assert.match(v.reasons.join(), /EVIDENCE_PADDING/);
});

test('amount above auto-limit reviews, above hard limit blocks', () => {
  assert.equal(evaluate({ ...base, amountCents: DEFAULT_POLICY.autoLimitCents + 1 }).decision, 'REVIEW');
  assert.equal(evaluate({ ...base, amountCents: DEFAULT_POLICY.hardLimitCents + 1 }).decision, 'BLOCK');
});

test('rolling 24h budget triggers review', () => {
  const v = evaluate({ ...base, spent24hCents: DEFAULT_POLICY.rolling24hLimitCents });
  assert.equal(v.decision, 'REVIEW');
  assert.match(v.reasons.join(), /ROLLING_24H/);
});

test('repeat-blocked vendor escalates to review', () => {
  assert.equal(evaluate({ ...base, vendorPriorBlocks: 3 }).decision, 'REVIEW');
});
