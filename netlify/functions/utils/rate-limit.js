// Netlify Functions - Rate Limiting Utility
// In-memory rate limiting with TTL cleanup

const rateLimitStore = new Map();

/**
 * Clean expired entries periodically
 */
function startCleanupInterval() {
  setInterval(() => {
    const now = Date.now();
    for (const [key, entries] of rateLimitStore.entries()) {
      const validEntries = entries.filter(e => e.expires > now);
      if (validEntries.length === 0) {
        rateLimitStore.delete(key);
      } else {
        rateLimitStore.set(key, validEntries);
      }
    }
  }, 60000); // Clean every minute
}

startCleanupInterval();

/**
 * Check and increment rate limit
 * @param {string} key - Unique identifier (e.g., IP address)
 * @param {number} limit - Maximum requests allowed
 * @param {number} windowMs - Time window in milliseconds
 * @returns {Object} { allowed: boolean, remaining: number, resetTime: number }
 */
function checkRateLimit(key, limit, windowMs) {
  const now = Date.now();
  const windowStart = now - windowMs;

  let entries = rateLimitStore.get(key) || [];

  // Filter out expired entries
  entries = entries.filter(e => e.timestamp > windowStart);

  if (entries.length >= limit) {
    const oldestEntry = entries[0];
    return {
      allowed: false,
      remaining: 0,
      resetTime: oldestEntry.timestamp + windowMs,
      retryAfter: Math.ceil((oldestEntry.timestamp + windowMs - now) / 1000)
    };
  }

  // Add current request
  entries.push({ timestamp: now, expires: now + windowMs });
  rateLimitStore.set(key, entries);

  return {
    allowed: true,
    remaining: limit - entries.length,
    resetTime: now + windowMs
  };
}

/**
 * Get client IP from request
 */
function getClientIP(req) {
  // NF-4 (documented limitation, NOT a full resolution):
  // Netlify does not expose a dedicated trusted-client-IP header the way
  // Cloudflare does (cf-connecting-ip). The only per-request client signal is
  // x-forwarded-for, which any upstream proxy chain can extend. Reading the
  // LAST entry is the standard heuristic: the edge appends the hop it saw, so
  // the trailing value is less likely to be client-chosen than the leading
  // ones. It is still not guaranteed trusted — an attacker behind the same
  // edge could inject an extra trailing hop if the edge echoes them.
  //
  // Consequence: IP-keyed rate limiting here is ADVISORY abuse-control, not
  // a hard guarantee. Real protection for auth comes from (a) the signed
  // access-token check and (b) the in-memory per-process cap, both of which
  // do not depend on a trustworthy IP. The IP key only broadens coverage
  // across users. If hard per-client throttling is required in production,
  // deploy a trusted shared store (Redis / Vercel KV / Netlify Volumes) keyed
  // by a verified identity — see VERQYO_SECURITY_REMEDIATION_REPORT.md.
  const xff = req.headers.get('x-forwarded-for');
  if (xff) {
    const parts = xff.split(',');
    return parts[parts.length - 1].trim() || 'unknown';
  }
  return req.headers.get('cf-connecting-ip') ||
         req.headers.get('x-real-ip') ||
         'unknown';
}

/**
 * Rate limit middleware for Netlify Functions (modern Request/Response API)
 */
function createRateLimiter(limit, windowMs) {
  return async (req, context) => {
    const ip = getClientIP(req);
    const key = `${new URL(req.url).pathname}:${ip}`;
    const result = checkRateLimit(key, limit, windowMs);

    if (!result.allowed) {
      return new Response(JSON.stringify({
        error: 'Rate limit exceeded',
        retryAfter: result.retryAfter
      }), {
        status: 429,
        headers: {
          'Content-Type': 'application/json',
          'Retry-After': result.retryAfter.toString(),
          'X-RateLimit-Limit': limit.toString(),
          'X-RateLimit-Remaining': '0',
          'X-RateLimit-Reset': Math.ceil(result.resetTime / 1000).toString()
        }
      });
    }

    // Add rate limit headers to context for response
    context.rateLimit = {
      limit,
      remaining: result.remaining,
      reset: Math.ceil(result.resetTime / 1000)
    };

    return null; // Continue to handler
  };
}

/**
 * Pre-configured rate limiters
 */
const rateLimiters = {
  // 5 attempts per 15 minutes
  authLogin: createRateLimiter(5, 15 * 60 * 1000),
  // 60 requests per minute
  authVerify: createRateLimiter(60, 60 * 1000),
  // 10 refreshes per hour — token renewal, not credential guessing
  authRefresh: createRateLimiter(10, 60 * 60 * 1000),
  // 3 deploys per hour
  deploy: createRateLimiter(3, 60 * 60 * 1000)
};

export {
  checkRateLimit,
  getClientIP,
  createRateLimiter,
  rateLimiters
};