// The access token lives in memory only (never localStorage). The refresh token is an HttpOnly cookie.
let accessToken = null;
let currentUser = null;
let refreshing = null;

const JSON_HEADERS = { 'Content-Type': 'application/json' };

export function getUser() {
  return currentUser;
}

async function refresh() {
  if (!refreshing) {
    refreshing = fetch('/api/v1/auth/refresh/', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'X-Requested-With': 'ShieldForge' },
    })
      .then(async (r) => {
        if (!r.ok) return false;
        const data = await r.json();
        accessToken = data.access;
        currentUser = data.user;
        return true;
      })
      .finally(() => {
        refreshing = null;
      });
  }
  return refreshing;
}

export async function restoreSession() {
  return accessToken ? true : refresh();
}

export async function login(email, password) {
  const r = await fetch('/api/v1/auth/login/', {
    method: 'POST',
    credentials: 'same-origin',
    headers: JSON_HEADERS,
    body: JSON.stringify({ email, password }),
  });
  if (!r.ok) throw new Error(r.status === 429 ? 'Too many attempts. Try again shortly.' : 'Invalid email or password.');
  const data = await r.json();
  accessToken = data.access;
  currentUser = data.user;
  return data.user;
}

export async function logout() {
  await fetch('/api/v1/auth/logout/', { method: 'POST', credentials: 'same-origin' });
  accessToken = null;
  currentUser = null;
}

export function canWrite(user = currentUser) {
  return !!user && (user.role === 'ADMIN' || user.role === 'DEVELOPER');
}

export async function api(path, options = {}, retry = true) {
  const opts = { ...options };
  if (opts.json !== undefined) {
    opts.body = JSON.stringify(opts.json);
    delete opts.json;
  }
  // FormData (file uploads) must set its own multipart Content-Type with the boundary.
  const base = opts.body instanceof FormData ? {} : JSON_HEADERS;
  const r = await fetch(`/api/v1${path}`, {
    ...opts,
    credentials: 'same-origin',
    headers: { ...base, ...(opts.headers || {}), Authorization: `Bearer ${accessToken}` },
  });
  if (r.status === 401 && retry && (await refresh())) return api(path, options, false);
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    const err = new Error(errorMessage(body, r.status));
    err.status = r.status;
    err.body = body;
    throw err;
  }
  return r.status === 204 ? null : r.json();
}

// DRF errors are {"detail": "..."} or {"field": ["..."]}; show the first readable message.
export function errorMessage(body, status) {
  if (status === 429) return 'Too many requests. Wait a minute and try again.';
  if (status === 413) return body?.detail || 'The file is too large.';
  if (body && typeof body === 'object') {
    if (typeof body.detail === 'string') return body.detail;
    for (const [field, v] of Object.entries(body)) {
      const msg = Array.isArray(v) ? v[0] : typeof v === 'string' ? v : null;
      if (msg) return field === 'non_field_errors' || field === 'detail' ? msg : `${field.replace(/_/g, ' ')}: ${msg}`;
    }
  }
  return `Request failed (${status})`;
}

export const listOf = (data) => (Array.isArray(data) ? data : data?.results ?? []);

// Authenticated file download (report exports): fetch with the bearer token, then save the blob.
export async function download(path, fallbackName, retry = true) {
  const r = await fetch(`/api/v1${path}`, { credentials: 'same-origin', headers: { Authorization: `Bearer ${accessToken}` } });
  if (r.status === 401 && retry && (await refresh())) return download(path, fallbackName, false);
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(errorMessage(body, r.status));
  }
  const name = /filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '')?.[1] || fallbackName;
  const url = URL.createObjectURL(await r.blob());
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
