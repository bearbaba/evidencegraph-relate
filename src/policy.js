'use strict';
/**
 * Pure spend-policy engine for EvidenceGraph.
 * All money amounts are integer minor units (cents) to avoid float drift.
 * The engine is deterministic: same facts in, same decision out.
 */

const DEFAULT_POLICY = Object.freeze({
  autoLimitCents: 200, // <= $2.00 may auto-allow
  hardLimitCents: 5000, // > $50.00 always blocks
  rolling24hLimitCents: 2000, // rolling 24h spend above $20.00 needs owner review
  minDistinctEvidence: 2,
});

/**
 * @param {object} facts
 * @param {number} facts.amountCents
 * @param {number} facts.presentedEvidence  evidence items attached to the request
 * @param {number} facts.distinctEvidence   distinct evidence IDs after graph dedupe
 * @param {number} facts.distinctHashes     distinct content hashes after graph dedupe
 * @param {string} facts.vendorStatus       'active' | 'revoked' | 'unknown'
 * @param {number} facts.vendorPriorBlocks  prior BLOCK decisions against this vendor
 * @param {number} facts.spent24hCents      already-approved spend in the last 24h
 * @param {object} [policy]
 * @returns {{decision:'ALLOW'|'REVIEW'|'BLOCK', reasons:string[]}}
 */
function evaluate(facts, policy = DEFAULT_POLICY) {
  const reasons = [];
  let decision = 'ALLOW';

  const block = (r) => { decision = 'BLOCK'; reasons.push(r); };
  const review = (r) => { if (decision !== 'BLOCK') decision = 'REVIEW'; reasons.push(r); };

  // Counterparty identity first: a revoked vendor never gets paid.
  if (facts.vendorStatus === 'revoked') block('VENDOR_REVOKED: counterparty badge is revoked');
  else if (facts.vendorStatus === 'unknown') review('VENDOR_UNKNOWN: counterparty has no verified badge');
  if (facts.vendorPriorBlocks >= 3) review(`VENDOR_RISK: ${facts.vendorPriorBlocks} prior blocked requests`);

  // Evidence must be distinct by ID and by content hash. Padding a request
  // with duplicates is exactly the attack this gate exists to stop.
  const distinct = Math.min(facts.distinctEvidence, facts.distinctHashes);
  if (distinct < policy.minDistinctEvidence) {
    block(`INSUFFICIENT_EVIDENCE: ${distinct} distinct evidence item(s), need ${policy.minDistinctEvidence}`);
  } else if (facts.presentedEvidence > distinct) {
    review(`EVIDENCE_PADDING: ${facts.presentedEvidence} presented but only ${distinct} distinct`);
  }

  // Amount rules.
  if (facts.amountCents > policy.hardLimitCents) {
    block(`HARD_LIMIT: ${facts.amountCents} exceeds hard limit ${policy.hardLimitCents}`);
  } else if (facts.amountCents > policy.autoLimitCents) {
    review(`ABOVE_AUTO_LIMIT: ${facts.amountCents} exceeds auto-limit ${policy.autoLimitCents}`);
  }
  if (facts.spent24hCents + facts.amountCents > policy.rolling24hLimitCents) {
    review(`ROLLING_24H: ${facts.spent24hCents}+${facts.amountCents} exceeds 24h limit ${policy.rolling24hLimitCents}`);
  }

  if (decision === 'ALLOW') reasons.push('ALL_CHECKS_PASSED');
  return { decision, reasons };
}

module.exports = { evaluate, DEFAULT_POLICY };
