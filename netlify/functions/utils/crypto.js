// Netlify Functions - Crypto Utilities
// PBKDF2 verification for admin authentication

import crypto from 'crypto';

// Admin credentials from environment (never in repo)
const ADMIN_SALT = process.env.ADMIN_SALT;
const ADMIN_HASH = process.env.ADMIN_HASH;

// NF-7: parseInt of a garbage env value yields NaN, which makes pbkdf2Sync
// throw a RangeError. Clamp to a sane floor so misconfiguration degrades to a
// failed login rather than a 500.
function parseIterations(raw) {
  const n = parseInt(raw, 10);
  return Number.isFinite(n) && n >= 100000 ? n : 200000;
}
const ADMIN_ITERATIONS = parseIterations(process.env.ADMIN_ITERATIONS);

/**
 * Verify a password against the stored PBKDF2 hash
 * Uses constant-time comparison to prevent timing attacks
 */
async function verifyPassword(password) {
  if (!ADMIN_SALT || !ADMIN_HASH) {
    throw new Error('Admin credentials not configured in environment');
  }

  // NF-7: reject non-string input before pbkdf2Sync, which throws
  // ERR_INVALID_ARG_TYPE on undefined/objects. Malformed input = invalid,
  // not a crash.
  if (typeof password !== 'string' || password.length === 0) {
    return false;
  }

  const saltBuffer = Buffer.from(ADMIN_SALT, 'hex');
  const key = crypto.pbkdf2Sync(password, saltBuffer, ADMIN_ITERATIONS, 32, 'sha256');
  const computedHash = key.toString('hex');
  const expectedHash = Buffer.from(ADMIN_HASH, 'hex');
  const computedBuffer = Buffer.from(computedHash, 'hex');

  // NF-7: guard length mismatch before timingSafeEqual to prevent exception
  if (computedBuffer.length !== expectedHash.length) {
    return false;
  }
  return crypto.timingSafeEqual(computedBuffer, expectedHash);
}

/**
 * Generate SHA-1 hash for Netlify deploy integrity check
 */
async function sha1(data) {
  const hash = crypto.createHash('sha1');
  hash.update(data);
  return hash.digest('hex');
}

/**
 * Generate SHA-256 hash
 */
async function sha256(data) {
  const hash = crypto.createHash('sha256');
  hash.update(data);
  return hash.digest('hex');
}

export {
  verifyPassword,
  sha1,
  sha256
};