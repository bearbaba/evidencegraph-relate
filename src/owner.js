'use strict';
/**
 * Owner approval for REVIEW decisions: the accountable human owner signs the
 * request intent hash with an Ed25519 key. The gate verifies the signature
 * before a REVIEW may become an ALLOW. No signature, no payment.
 */
const crypto = require('node:crypto');
const { sha256 } = require('./graph');

function intentHash(req) {
  const evidenceIds = req.evidence.map((e) => e.id).sort().join(',');
  return sha256([req.id, req.agentId, req.vendorId, req.amountCents, evidenceIds].join('|'));
}

function makeOwner() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { publicKey, privateKey };
}

function signIntent(owner, req) {
  const hash = intentHash(req);
  const sig = crypto.sign(null, Buffer.from(hash, 'utf8'), owner.privateKey);
  return { intentHash: hash, signature: sig.toString('base64') };
}

function verifyIntent(ownerPublicKey, req, approval) {
  if (!approval || approval.intentHash !== intentHash(req)) return false;
  try {
    return crypto.verify(
      null,
      Buffer.from(approval.intentHash, 'utf8'),
      ownerPublicKey,
      Buffer.from(approval.signature, 'base64'),
    );
  } catch {
    return false;
  }
}

module.exports = { intentHash, makeOwner, signIntent, verifyIntent };
