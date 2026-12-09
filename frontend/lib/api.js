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

export async function api(path, options = {}, retry = true) {
  const r = await fetch(`/api/v1${path}`, {
    ...options,
    credentials: 'same-origin',
    headers: { ...JSON_HEADERS, ...(options.headers || {}), Authorization: `Bearer ${accessToken}` },
  });
  if (r.status === 401 && retry && (await refresh())) return api(path, options, false);
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    const err = new Error(body.detail || `Request failed (${r.status})`);
    err.status = r.status;
    err.body = body;
    throw err;
  }
  return r.status === 204 ? null : r.json();
}
