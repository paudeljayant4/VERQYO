// Netlify Functions - Auth Refresh
// POST /.netlify/functions/auth/refresh
// Exchanges a valid refresh token (httpOnly cookie) for a new access token.
// Completes the 15m access / 7d refresh design documented in
// NETLIFY_FUNCTIONS_ARCHITECTURE.md — without it, the refresh cookie issued
// at login is unread and sessions hard-expire every 15 minutes.

import { refreshAccessToken } from '../utils/jwt.js';
import { rateLimiters } from '../utils/rate-limit.js';

export default async function handler(req, context) {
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

  if (req.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method not allowed' }), {
      status: 405,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const rateLimitResult = await rateLimiters.authRefresh(req, context);
  if (rateLimitResult) return rateLimitResult;

  const cookieHeader = req.headers.get('cookie') || '';
  const cookieMatch = cookieHeader.match(/refresh_token=([^;]+)/);
  if (!cookieMatch) {
    return new Response(JSON.stringify({ error: 'No refresh token' }), {
      status: 401,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Credentials': 'true'
      }
    });
  }

  // refreshAccessToken enforces type === 'refresh' before minting.
  const accessToken = refreshAccessToken(cookieMatch[1]);
  if (!accessToken) {
    return new Response(JSON.stringify({ error: 'Invalid refresh token' }), {
      status: 403,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Credentials': 'true'
      }
    });
  }

  const accessCookie = [
    `auth_token=${accessToken}`,
    'HttpOnly',
    'Secure',
    'SameSite=Strict',
    'Path=/',
    `Max-Age=${15 * 60}`
  ].join('; ');

  return new Response(JSON.stringify({ success: true, expiresIn: 15 * 60 }), {
    status: 200,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
      'Access-Control-Allow-Credentials': 'true',
      'Set-Cookie': accessCookie
    }
  });
}
