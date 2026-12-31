import crypto from 'node:crypto';

export const COOKIE_NAME = 'diary_session';
const DEFAULT_TTL_SECONDS = 60 * 60 * 24; // 24 hours

// Ephemeral in-memory signing secret fallback when SESSION_SECRET is unset.
// No Tracker passwords or password hashes are ever stored on the server.
const stateKey = Symbol.for('diary2027.serverAuthState');
const state = (globalThis[stateKey] ||= {
  ephemeralSecret: crypto.randomBytes(32),
  revokedJtis: new Map(), // jti -> expSec
  diaryStore: null,
});

function getSigningSecret() {
  const fromEnv = process.env.SESSION_SECRET;
  if (typeof fromEnv === 'string' && fromEnv.trim().length >= 16) {
    return Buffer.from(fromEnv.trim(), 'utf8');
  }
  return state.ephemeralSecret;
}

export function getSessionTtlSeconds() {
  const raw = Number(process.env.SESSION_TTL_SECONDS);
  if (Number.isFinite(raw) && raw >= 60 && raw <= 60 * 60 * 24 * 30) {
    return Math.floor(raw);
  }
  return DEFAULT_TTL_SECONDS;
}

// ---------------------------------------------------------------- cookies & tokens

function signPayload(encodedPayload) {
  return crypto
    .createHmac('sha256', getSigningSecret())
    .update(encodedPayload)
    .digest('base64url');
}

export function parseCookies(req) {
  const header = req.headers?.cookie || '';
  const out = Object.create(null);
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

export function verifySessionToken(token) {
  if (typeof token !== 'string' || !token) return { valid: false, reason: 'missing' };
  const dot = token.indexOf('.');
  if (dot <= 0 || dot !== token.lastIndexOf('.')) return { valid: false, reason: 'invalid' };
  const encoded = token.slice(0, dot);
  const providedSig = token.slice(dot + 1);
  const expectedSig = signPayload(encoded);
  const a = Buffer.from(providedSig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: 'invalid' };
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, reason: 'invalid' };
  }
  if (!payload || payload.typ !== 'diary-session' || typeof payload.exp !== 'number' || typeof payload.jti !== 'string') {
    return { valid: false, reason: 'invalid' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.exp <= nowSec) {
    return { valid: false, reason: 'expired' };
  }
  if (state.revokedJtis.has(payload.jti)) {
    return { valid: false, reason: 'revoked' };
  }
  return { valid: true, payload, expiresAt: new Date(payload.exp * 1000).toISOString() };
}

export function getSessionFromRequest(req) {
  const cookies = parseCookies(req);
  const token = cookies[COOKIE_NAME];
  return verifySessionToken(token);
}

export function buildClearSessionCookie() {
  return `${COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None; Partitioned`;
}

// ---------------------------------------------------------------- CSRF check

export function verifyCsrf(req) {
  const method = (req.method || 'GET').toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true;

  const origin = req.headers?.origin;
  const host = (req.headers?.['x-forwarded-host'] || req.headers?.host || '').split(',')[0].trim();
  if (origin) {
    if (!host) return false;
    try {
      const parsed = new URL(origin);
      if (parsed.host !== host) return false;
    } catch {
      return false;
    }
    return true;
  }

  const xrw = req.headers?.['x-requested-with'];
  return typeof xrw === 'string' && xrw.toLowerCase() === 'diary-client';
}

// ---------------------------------------------------------------- response helpers

export function applyNoStoreHeaders(res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
}

export function sendJson(res, status, payload, extraHeaders = {}) {
  applyNoStoreHeaders(res);
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  res.end(JSON.stringify(payload));
}

// ---------------------------------------------------------------- protected legacy store

export function getDiaryData() {
  return state.diaryStore;
}

// ---------------------------------------------------------------- route handlers

export function handleSessionGet(req, res) {
  if (req.method !== 'GET') {
    return sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
  }
  return sendJson(res, 200, {
    state: 'LOCAL_AUTH_ONLY',
    localOnly: true,
    message: 'Tracker authentication is stored and verified locally on each device.',
  });
}

export async function handleVerifyPost(req, res) {
  if (req.method !== 'POST') {
    return sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
  }
  return sendJson(res, 410, {
    error: 'LOCAL_AUTH_ONLY',
    message: 'Shared backend password verification has been removed. Unlock Tracker locally on your device.',
  });
}

export async function handleSetupPost(req, res) {
  if (req.method !== 'POST') {
    return sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
  }
  return sendJson(res, 410, {
    error: 'LOCAL_AUTH_ONLY',
    message: 'Shared backend password setup has been removed. Create your Tracker password locally on your device.',
  });
}

export function handleLogoutPost(req, res) {
  if (req.method !== 'POST') {
    return sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
  }
  if (!verifyCsrf(req)) {
    return sendJson(res, 403, { error: 'CSRF_REJECTED' });
  }
  const cookies = parseCookies(req);
  const token = cookies[COOKIE_NAME];
  if (token) {
    const result = verifySessionToken(token);
    if (result.valid) state.revokedJtis.set(result.payload.jti, result.payload.exp);
  }
  return sendJson(
    res,
    200,
    { state: 'LOCKED', localOnly: true },
    { 'Set-Cookie': buildClearSessionCookie() }
  );
}

// Fail-closed: direct API access can never bypass authorization for any remotely stored data.
export async function handleDiaryRoute(req, res) {
  const session = getSessionFromRequest(req);
  if (!session.valid) {
    const code = session.reason === 'expired' ? 'SESSION_EXPIRED' : 'UNAUTHORIZED';
    return sendJson(res, 401, { error: code });
  }

  if (req.method === 'GET') {
    return sendJson(res, 200, { data: getDiaryData() || null });
  }

  if (req.method === 'PUT' || req.method === 'POST' || req.method === 'DELETE') {
    return sendJson(res, 410, {
      error: 'LOCAL_STORAGE_ONLY',
      message: 'Tracker records are encrypted and stored locally on each device.',
    });
  }

  return sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
}
