/** @type {import('next').NextConfig} */
// The browser only ever talks to this site. /api/* is proxied to the Django API, so the
// SameSite=Strict refresh cookie is first-party even when the API is hosted elsewhere.
const BACKEND_URL = process.env.BACKEND_URL || 'http://127.0.0.1:8000';

module.exports = {
  poweredByHeader: false,
  // Django routes all end in "/". Next would otherwise 308 "/api/v1/x/" -> "/api/v1/x", which breaks POSTs.
  skipTrailingSlashRedirect: true,
  experimental: {
    // The proxy buffers request bodies and rejects anything over 10 MB by default, which broke ZIP uploads
    // between 10 and 50 MB (the API's limit). 55 MB leaves room for multipart overhead; Django still
    // enforces 50 MB and returns a clean 413.
    proxyClientMaxBodySize: '55mb',
  },
  async rewrites() {
    return [{ source: '/api/v1/:path*/', destination: `${BACKEND_URL}/api/v1/:path*/` }];
  },
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
        ],
      },
    ];
  },
};
