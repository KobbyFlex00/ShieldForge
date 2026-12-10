import { NextResponse } from 'next/server';

// Forwards /api/v1/* to the Django API so the browser only ever talks to this site (the SameSite=Strict
// refresh cookie stays first-party). In production the API's Caddy front door only accepts requests that
// carry API_PROXY_SECRET, which is added here on the server and never reaches the browser.
const BACKEND_URL = (process.env.BACKEND_URL || 'http://127.0.0.1:8000').replace(/\/+$/, '');

export function proxy(request) {
  const { pathname, search } = request.nextUrl;
  const headers = new Headers(request.headers);
  headers.delete('x-shieldforge-proxy');  // never trust a client-supplied value
  if (process.env.API_PROXY_SECRET) headers.set('x-shieldforge-proxy', process.env.API_PROXY_SECRET);
  return NextResponse.rewrite(new URL(`${BACKEND_URL}${pathname}${search}`), { request: { headers } });
}

export const config = { matcher: '/api/v1/:path*' };
