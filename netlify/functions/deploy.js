// Netlify Functions - Deploy
// POST /.netlify/functions/deploy
// Proxies deploy to Netlify API with server-stored PAT

import { verifyToken } from './utils/jwt.js';
import { sha1 } from './utils/crypto.js';
import { rateLimiters } from './utils/rate-limit.js';
import { sanitize } from './utils/sanitize.js';

// Netlify deploy token from environment (never in repo)
const NETLIFY_DEPLOY_TOKEN = process.env.NETLIFY_DEPLOY_TOKEN;
const NETLIFY_SITE_ID = process.env.NETLIFY_SITE_ID;

// Request size limit (1MB) to prevent oversized payloads
const MAX_PAYLOAD_SIZE = 1024 * 1024;

// Valid file paths for deployment - only index.html at root is allowed
const VALID_DEPLOY_PATHS = ['/index.html', 'index.html'];

export default async function handler(req, context) {
  if (req.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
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

  if (!NETLIFY_DEPLOY_TOKEN || !NETLIFY_SITE_ID) {
    console.error('[DEPLOY] Missing environment: NETLIFY_DEPLOY_TOKEN or NETLIFY_SITE_ID');
    return new Response(JSON.stringify({ error: 'Deploy service not configured' }), {
      status: 503,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Credentials': 'true'
      }
    });
  }

  // Rate limiting
  const rateLimitResult = await rateLimiters.deploy(req, context);
  if (rateLimitResult) return rateLimitResult;

  // Verify auth token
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
    return new Response(JSON.stringify({ error: 'Authentication required' }), {
      status: 401,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Credentials': 'true'
      }
    });
  }

  const authResult = verifyToken(token, 'access');
  if (!authResult.valid) {
    const status = authResult.expired ? 401 : 403;
    return new Response(JSON.stringify({ error: authResult.error }), {
      status,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Credentials': 'true'
      }
    });
  }

  try {
    // Read raw body for size validation
    const rawBody = await req.text();

    // Validate payload size
    if (rawBody.length > MAX_PAYLOAD_SIZE) {
      return new Response(JSON.stringify({ error: 'Payload too large' }), {
        status: 413,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
          'Access-Control-Allow-Credentials': 'true'
        }
      });
    }

    let payload;
    try {
      payload = JSON.parse(rawBody);
    } catch {
      return new Response(JSON.stringify({ error: 'Invalid JSON payload' }), {
        status: 400,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
          'Access-Control-Allow-Credentials': 'true'
        }
      });
    }

    const { html, sha } = payload;

    if (!html || typeof html !== 'string' || !html.trim().startsWith('<!DOCTYPE html>')) {
      return new Response(JSON.stringify({ error: 'Invalid HTML payload' }), {
        status: 400,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
          'Access-Control-Allow-Credentials': 'true'
        }
      });
    }

    // Verify SHA-1 integrity if provided
    if (sha) {
      const computedSha = await sha1(html);
      if (computedSha !== sha) {
        return new Response(JSON.stringify({ error: 'HTML integrity check failed' }), {
          status: 400,
          headers: {
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
            'Access-Control-Allow-Credentials': 'true'
          }
        });
      }
    }

    // NF-1: Sanitize HTML — see utils/sanitize.js for scope + limitations
    const sanitizedHtml = sanitize(html);

    // Call Netlify Deploy API
    // Documentation: https://docs.netlify.com/api/deploys/
    // Validate NETLIFY_SITE_ID format (basic sanity check)
    if (!/^[a-z0-9-]+$/.test(NETLIFY_SITE_ID)) {
      console.error('[DEPLOY] Invalid NETLIFY_SITE_ID format');
      return new Response(JSON.stringify({ error: 'Deploy service misconfigured' }), {
        status: 503,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
          'Access-Control-Allow-Credentials': 'true'
        }
      });
    }

    // Only allow deployment of index.html at root - prevent path traversal
    const deployFiles = {
      'index.html': sanitizedHtml
    };

    const deployResp = await fetch(`https://api.netlify.com/api/v1/sites/${NETLIFY_SITE_ID}/deploys`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${NETLIFY_DEPLOY_TOKEN}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        files: deployFiles
      })
    });

    if (!deployResp.ok) {
      const errorText = await deployResp.text();
      // Details are logged server-side only; the client gets a generic message so
      // upstream Netlify errors (which can reference site IDs / internals) are
      // not disclosed.
      console.error('[DEPLOY] Netlify API error:', deployResp.status, errorText);
      return new Response(JSON.stringify({ error: 'Deploy failed. Please try again later.' }), {
        status: 502,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
          'Access-Control-Allow-Credentials': 'true'
        }
      });
    }

    const deployData = await deployResp.json();

    console.log(JSON.stringify({
      timestamp: new Date().toISOString(),
      event: 'deploy.success',
      user: authResult.claims.sub,
      deployId: deployData.id,
      url: deployData.ssl_url || deployData.url
    }));

    return new Response(JSON.stringify({
      success: true,
      deployId: deployData.id,
      url: deployData.ssl_url || deployData.url,
      message: 'Deployed successfully'
    }), {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Credentials': 'true'
      }
    });
  } catch (err) {
    console.error('[DEPLOY ERROR]', err);
    return new Response(JSON.stringify({ error: 'Deployment service unavailable' }), {
      status: 500,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
        'Access-Control-Allow-Credentials': 'true'
      }
    });
  }
}