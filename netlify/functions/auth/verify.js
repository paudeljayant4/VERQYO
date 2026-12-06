// Netlify Functions - Auth Verify
// GET /.netlify/functions/auth/verify
// Validates session token (from httpOnly cookie or Authorization header)

import { verifyToken } from '../utils/jwt.js';

export default async function handler(req, context) {
  // Handle CORS preflight
  if (req.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        'Access-Control-Allow-Credentials': 'true',
        'Access-Control-Max-Age': '86400'
      }
    });
  }

  if (req.method !== 'GET') {
    return new Response(JSON.stringify({ error: 'Method not allowed' }), {
      status: 405,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  // Extract token from cookie or Authorization header
  let token = null;
  const cookieHeader = req.headers.get('cookie') || '';
  const cookieMatch = cookieHeader.match(/auth_token=([^;]+)/);
  if (cookieMatch) {
    token = cookieMatch[1];
  } else {
    const authHeader = req.headers.get('authorization');
    if (authHeader?.startsWith('Bearer ')) {
      token = authHeader.slice(7);
    }
  }

  if (!token) {
    return new Response(JSON.stringify({ valid: false, error: 'No session token' }), {
      status: 401,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Credentials': 'true'
      }
    });
  }

  const result = verifyToken(token, 'access');

  if (!result.valid) {
    const status = result.expired ? 401 : 403;
    return new Response(JSON.stringify({ valid: false, error: result.error }), {
      status,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Credentials': 'true'
      }
    });
  }

  return new Response(JSON.stringify({
    valid: true,
    user: result.claims.sub,
    expiresIn: result.claims.exp - Math.floor(Date.now() / 1000)
  }), {
    status: 200,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
      'Access-Control-Allow-Credentials': 'true'
    }
  });
}