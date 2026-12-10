/** @type {import('next').NextConfig} */
// The browser only ever talks to this site: proxy.js forwards /api/v1/* to the Django API (BACKEND_URL).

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
