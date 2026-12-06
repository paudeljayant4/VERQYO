// Netlify Functions - Auth Login
// POST /.netlify/functions/auth/login
// Verifies credentials and sets httpOnly cookie

import { verifyPassword } from '../utils/crypto.js';
import { createTokenPair } from '../utils/jwt.js';
import { rateLimiters } from '../utils/rate-limit.js';

/**
 * Set httpOnly cookie header
 */
function setAuthCookie(accessToken, refreshToken) {
  const cookieOptions = [
    `auth_token=${accessToken}`,
    'HttpOnly',
    'Secure',
    'SameSite=Strict',
    'Path=/',
    `Max-Age=${15 * 60}` // 15 minutes
  ].join('; ');

  const refreshCookieOptions = [
    `refresh_token=${refreshToken}`,
    'HttpOnly',
    'Secure',
    'SameSite=Strict',
    'Path=/',
    `Max-Age=${7 * 24 * 60 * 60}` // 7 days
  ].join('; ');

  return [cookieOptions, refreshCookieOptions];
}

export default async function handler(req, context) {
  // Handle CORS preflight
  if (req.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Access-Control-Allow-Credentials': 'true',
        'Access-Control-Max-Age': '86400'
      }
    });
  }

  // Only allow POST
  if (req.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method not allowed' }), {
      status: 405,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  // Rate limiting
  const rateLimitResult = await rateLimiters.authLogin(req, context);
  if (rateLimitResult) return rateLimitResult;

  try {
    const { id, password } = await req.json();

    if (!id || !password) {
      return new Response(JSON.stringify({ error: 'ID and password required' }), {
        status: 400,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
          'Access-Control-Allow-Credentials': 'true'
        }
      });
    }

    // Verify credentials
    const valid = await verifyPassword(password);

    if (!valid) {
      // Log failed attempt
      console.log(JSON.stringify({
        timestamp: new Date().toISOString(),
        event: 'auth.login.failure',
        ip: req.headers.get('x-forwarded-for') || 'unknown',
        userAgent: req.headers.get('user-agent'),
        id
      }));

      return new Response(JSON.stringify({
        error: 'Invalid credentials',
        attemptsRemaining: context.rateLimit?.remaining || 0
      }), {
        status: 401,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
          'Access-Control-Allow-Credentials': 'true',
          'X-RateLimit-Limit': '5',
          'X-RateLimit-Remaining': (context.rateLimit?.remaining || '0').toString(),
          'X-RateLimit-Reset': (context.rateLimit?.reset || '0').toString()
        }
      });
    }

    // Log successful login
    console.log(JSON.stringify({
      timestamp: new Date().toISOString(),
      event: 'auth.login.success',
      ip: req.headers.get('x-forwarded-for') || 'unknown',
      userAgent: req.headers.get('user-agent'),
      id
    }));

    // Create token pair
    const { accessToken, refreshToken, expiresIn } = createTokenPair(id);
    const [accessCookie, refreshCookie] = setAuthCookie(accessToken, refreshToken);

    const headers = new Headers({
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
      'Access-Control-Allow-Credentials': 'true',
      'X-RateLimit-Limit': '5',
      'X-RateLimit-Remaining': (context.rateLimit?.remaining || '0').toString(),
      'X-RateLimit-Reset': (context.rateLimit?.reset || '0').toString()
    });
    // Two Set-Cookie headers must both be sent. A plain object literal
    // clobbers the duplicate key and would drop the access cookie, which the
    // deploy endpoint authenticates on — so build the header set with append.
    headers.append('Set-Cookie', accessCookie);
    headers.append('Set-Cookie', refreshCookie);

    return new Response(JSON.stringify({
      success: true,
      expiresIn
    }), { status: 200, headers });
  } catch (err) {
    console.error('[AUTH LOGIN ERROR]', err);

    return new Response(JSON.stringify({ error: 'Authentication service unavailable' }), {
      status: 500,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Credentials': 'true'
      }
    });
  }
}