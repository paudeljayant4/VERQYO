// Netlify Functions - Auth Logout
// POST /.netlify/functions/auth/logout
// Clears httpOnly auth cookies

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

  // Clear cookies by setting them expired
  const expired = 'Thu, 01 Jan 1970 00:00:00 GMT';
  const accessCookie = `auth_token=; HttpOnly; Secure; SameSite=Strict; Path=/; Expires=${expired}`;
  const refreshCookie = `refresh_token=; HttpOnly; Secure; SameSite=Strict; Path=/; Expires=${expired}`;

  const headers = new Headers({
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': 'https://verqyo.netlify.app',
    'Access-Control-Allow-Credentials': 'true'
  });
  // Both cleared cookies must be sent. An object literal would clobber the
  // duplicate Set-Cookie key and leave the access cookie in place.
  headers.append('Set-Cookie', accessCookie);
  headers.append('Set-Cookie', refreshCookie);

  return new Response(JSON.stringify({ success: true, message: 'Logged out' }), {
    status: 200,
    headers
  });
}