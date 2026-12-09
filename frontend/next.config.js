/** @type {import('next').NextConfig} */
// The browser only ever talks to this site. /api/* is proxied to the Django API, so the
// SameSite=Strict refresh cookie is first-party even when the API is hosted elsewhere.
const BACKEND_URL = process.env.BACKEND_URL || 'http://127.0.0.1:8000';

module.exports = {
  poweredByHeader: false,
  // Django routes all end in "/". Next would otherwise 308 "/api/v1/x/" -> "/api/v1/x", which breaks POSTs.
  skipTrailingSlashRedirect: true,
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
