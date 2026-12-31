import crypto from 'crypto';
import { initializeApp, getApps, getApp, cert } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getFirestore } from 'firebase-admin/firestore';

export const FIREBASE_PROJECT_ID =
  String(process.env.FIREBASE_PROJECT_ID || process.env.VITE_FIREBASE_PROJECT_ID || 'gen-lang-client-0403512109').trim();

export const FIREBASE_DATABASE_ID =
  String(
    process.env.FIREBASE_DATABASE_ID ||
      process.env.VITE_FIREBASE_DATABASE_ID ||
      'ai-studio-remixthiboostsoc-317f84c2-315a-4b62-8809-884f79de6159'
  ).trim();

function parseServiceAccountFromEnv() {
  const rawJson = String(process.env.FIREBASE_SERVICE_ACCOUNT_KEY || '').trim();
  if (rawJson) {
    try {
      const parsed = JSON.parse(rawJson);
      if (parsed && parsed.project_id && parsed.client_email && parsed.private_key) {
        return {
          projectId: String(parsed.project_id).trim(),
          clientEmail: String(parsed.client_email).trim(),
          privateKey: String(parsed.private_key).replace(/\\n/g, '\n'),
        };
      }
    } catch {
      return null;
    }
  }

  const clientEmail = String(process.env.FIREBASE_CLIENT_EMAIL || '').trim();
  const privateKey = String(process.env.FIREBASE_PRIVATE_KEY || '').replace(/\\n/g, '\n').trim();
  if (FIREBASE_PROJECT_ID && clientEmail && privateKey) {
    return {
      projectId: FIREBASE_PROJECT_ID,
      clientEmail,
      privateKey,
    };
  }
  return null;
}

let cachedServices = null;

export function getAdminServices() {
  const serviceAccount = parseServiceAccountFromEnv();
  const hasFullCredentials = Boolean(serviceAccount);

  if (cachedServices && cachedServices.configured === hasFullCredentials) {
    return cachedServices;
  }

  let app;
  try {
    app = getApps().length > 0 ? getApp() : null;
    if (!app) {
      if (serviceAccount) {
        app = initializeApp({
          credential: cert(serviceAccount),
          projectId: serviceAccount.projectId,
        });
      } else {
        app = initializeApp({
          projectId: FIREBASE_PROJECT_ID,
        });
      }
    }
  } catch (err) {
    return {
      app: null,
      auth: null,
      db: null,
      configured: false,
      projectId: FIREBASE_PROJECT_ID,
      databaseId: FIREBASE_DATABASE_ID,
      missingReason: `Initialisation Firebase Admin impossible : ${err?.message || 'erreur inconnue'}`,
    };
  }

  const auth = getAuth(app);
  const db = hasFullCredentials
    ? FIREBASE_DATABASE_ID && FIREBASE_DATABASE_ID !== '(default)'
      ? getFirestore(app, FIREBASE_DATABASE_ID)
      : getFirestore(app)
    : null;

  cachedServices = {
    app,
    auth,
    db,
    configured: hasFullCredentials,
    projectId: serviceAccount?.projectId || FIREBASE_PROJECT_ID,
    databaseId: FIREBASE_DATABASE_ID,
    missingReason: hasFullCredentials
      ? null
      : 'Variables serveur Firebase Admin manquantes (configurez FIREBASE_SERVICE_ACCOUNT_KEY ou FIREBASE_CLIENT_EMAIL + FIREBASE_PRIVATE_KEY dans Vercel).',
  };

  return cachedServices;
}

export function setSecurityHeaders(res) {
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

export function sendJson(res, statusCode, payload) {
  setSecurityHeaders(res);
  return res.status(statusCode).json(payload);
}

export function extractBearerToken(req) {
  const header = String(req.headers?.authorization || req.headers?.Authorization || '').trim();
  if (!header.toLowerCase().startsWith('bearer ')) return '';
  return header.slice(7).trim();
}

export async function verifyBearerUser(req) {
  const token = extractBearerToken(req);
  if (!token) {
    const err = new Error('Authentification requise. Connectez-vous avec Google pour continuer.');
    err.status = 401;
    throw err;
  }

  const { auth } = getAdminServices();
  if (!auth) {
    const err = new Error("Service d'authentification serveur indisponible.");
    err.status = 503;
    throw err;
  }

  try {
    const decoded = await auth.verifyIdToken(token);
    return {
      uid: decoded.uid,
      email: decoded.email || '',
      name: decoded.name || '',
      emailVerified: Boolean(decoded.email_verified),
      isClaimAdmin: decoded.admin === true || decoded.role === 'admin',
      decoded,
    };
  } catch {
    const err = new Error('Session invalide ou expirée. Veuillez vous reconnecter avec Google.');
    err.status = 401;
    throw err;
  }
}

export async function isUserAdmin(user, db) {
  if (user?.isClaimAdmin) return true;
  if (!db || !user?.uid) return false;
  try {
    const snap = await db.collection('users').doc(user.uid).get();
    if (!snap.exists) return false;
    const role = String(snap.data()?.role || '').toLowerCase();
    return role === 'admin' || role === 'super_admin';
  } catch {
    return false;
  }
}

export async function parseRequestBody(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
    return req.body;
  }
  if (Buffer.isBuffer(req.body)) {
    const text = req.body.toString('utf8').trim();
    if (!text) return {};
    try {
      return JSON.parse(text);
    } catch {
      return Object.fromEntries(new URLSearchParams(text).entries());
    }
  }
  if (typeof req.body === 'string') {
    const text = req.body.trim();
    if (!text) return {};
    try {
      return JSON.parse(text);
    } catch {
      return Object.fromEntries(new URLSearchParams(text).entries());
    }
  }

  return await new Promise((resolve) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        resolve(Object.fromEntries(new URLSearchParams(raw).entries()));
      }
    });
    req.on('error', () => resolve({}));
  });
}

export async function parseRawRequestBody(req) {
  if (typeof req.rawBody === 'string') return req.rawBody;
  if (Buffer.isBuffer(req.rawBody)) return req.rawBody.toString('utf8');
  if (typeof req.body === 'string') return req.body;
  if (Buffer.isBuffer(req.body)) return req.body.toString('utf8');
  if (req.body && typeof req.body === 'object') return JSON.stringify(req.body);

  return await new Promise((resolve) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(''));
  });
}

export function safeTimingEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function sanitizeDocId(value, fallbackPrefix = 'doc') {
  const cleaned = String(value || '')
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, '_')
    .slice(0, 120);
  return cleaned || `${fallbackPrefix}_${crypto.randomUUID()}`;
}

export function resolveBaseUrl(req) {
  const configured = String(process.env.APP_URL || '').trim().replace(/\/+$/, '');
  if (configured && /^https?:\/\//i.test(configured) && !configured.includes('MY_APP_URL')) {
    return configured;
  }
  const proto = String(req.headers?.['x-forwarded-proto'] || 'https').split(',')[0].trim();
  const host = String(req.headers?.['x-forwarded-host'] || req.headers?.host || '').split(',')[0].trim();
  if (host) return `${proto === 'http' ? 'http' : 'https'}://${host}`;
  return 'https://panel.thiboost.online';
}
