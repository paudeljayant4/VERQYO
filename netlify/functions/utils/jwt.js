// Netlify Functions - JWT Utilities
// Session token management for admin authentication

import crypto from 'crypto';

// JWT secret from environment (never in repo)
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_ALGORITHM = 'HS256';
const ACCESS_TOKEN_EXPIRY = 15 * 60; // 15 minutes
const REFRESH_TOKEN_EXPIRY = 7 * 24 * 60 * 60; // 7 days

if (!JWT_SECRET) {
  throw new Error('JWT_SECRET not configured in environment');
}

/**
 * Base64URL encode
 */
function base64urlEncode(str) {
  return Buffer.from(str)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
}

/**
 * Base64URL decode
 */
function base64urlDecode(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  const padding = str.length % 4;
  if (padding) str += '='.repeat(4 - padding);
  return Buffer.from(str, 'base64').toString();
}

/**
 * Create JWT token
 */
function signToken(payload, expiresIn) {
  const header = { alg: JWT_ALGORITHM, typ: 'JWT' };
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    ...payload,
    iat: now,
    exp: now + expiresIn
  };

  const encodedHeader = base64urlEncode(JSON.stringify(header));
  const encodedClaims = base64urlEncode(JSON.stringify(claims));
  const signatureInput = `${encodedHeader}.${encodedClaims}`;

  const signature = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(signatureInput)
    .digest();

  const encodedSignature = base64urlEncode(signature);
  return `${encodedHeader}.${encodedClaims}.${encodedSignature}`;
}

/**
 * Verify JWT token
 */
function verifyToken(token, expectedType = null) {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return { valid: false, error: 'Invalid token format' };

    const [encodedHeader, encodedClaims, encodedSignature] = parts;
    const signatureInput = `${encodedHeader}.${encodedClaims}`;

    // Verify signature
    const expectedSignature = crypto
      .createHmac('sha256', JWT_SECRET)
      .update(signatureInput)
      .digest();

    const expectedEncoded = base64urlEncode(expectedSignature);

    // Fix NF-5: timingSafeEqual length-mismatch throws
    // Use length check before timingSafeEqual to prevent exception
    const sigBuffer = Buffer.from(encodedSignature);
    const expectedBuffer = Buffer.from(expectedEncoded);
    if (sigBuffer.length !== expectedBuffer.length ||
        !crypto.timingSafeEqual(sigBuffer, expectedBuffer)) {
      return { valid: false, error: 'Invalid signature' };
    }

    // Decode and verify claims
    const claims = JSON.parse(base64urlDecode(encodedClaims));
    const now = Math.floor(Date.now() / 1000);

    if (claims.exp && claims.exp < now) {
      return { valid: false, error: 'Token expired', expired: true };
    }

    // Fix NF-3: Refresh token usable as access token
    // Enforce token type claim if expectedType is provided
    if (expectedType && claims.type !== expectedType) {
      return { valid: false, error: `Token type mismatch: expected ${expectedType}` };
    }

    return { valid: true, claims };
  } catch (err) {
    return { valid: false, error: 'Invalid token' };
  }
}

/**
 * Create access token (short-lived)
 */
function createAccessToken(userId) {
  return signToken({ sub: userId, type: 'access' }, ACCESS_TOKEN_EXPIRY);
}

/**
 * Create refresh token (long-lived)
 */
function createRefreshToken(userId) {
  return signToken({ sub: userId, type: 'refresh' }, REFRESH_TOKEN_EXPIRY);
}

/**
 * Create token pair
 */
function createTokenPair(userId) {
  return {
    accessToken: createAccessToken(userId),
    refreshToken: createRefreshToken(userId),
    expiresIn: ACCESS_TOKEN_EXPIRY
  };
}

/**
 * Refresh access token using refresh token
 */
function refreshAccessToken(refreshToken) {
  // NF-3: enforce refresh-type explicitly so an access token cannot be
  // passed to the refresh flow and mint a new access token.
  const result = verifyToken(refreshToken, 'refresh');
  if (!result.valid) return null;
  return createAccessToken(result.claims.sub);
}

export {
  signToken,
  verifyToken,
  createAccessToken,
  createRefreshToken,
  createTokenPair,
  refreshAccessToken,
  ACCESS_TOKEN_EXPIRY,
  REFRESH_TOKEN_EXPIRY
};