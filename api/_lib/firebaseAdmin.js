import {
  setSecurityHeaders,
  sendJson,
  parseRequestBody,
  parseRawRequestBody,
  safeTimingEqual,
  sanitizeDocId,
  resolveBaseUrl,
} from './http.js';

export {
  setSecurityHeaders,
  sendJson,
  parseRequestBody,
  parseRawRequestBody,
  safeTimingEqual,
  sanitizeDocId,
  resolveBaseUrl,
};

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

/**
 * Lazily loads firebase-admin modules inside the function handler so cold-start
 * or Node version issues return structured JSON errors instead of opaque 500 crashes.
 */
export async function getAdminServices() {
  const serviceAccount = parseServiceAccountFromEnv();
  const hasFullCredentials = Boolean(serviceAccount);

  if (cachedServices && cachedServices.configured === hasFullCredentials) {
    return cachedServices;
  }

  try {
    const appMod = await import('firebase-admin/app');
    const authMod = await import('firebase-admin/auth');
    const firestoreMod = await import('firebase-admin/firestore');

    const { initializeApp, getApps, getApp, cert } = appMod;
    const { getAuth } = authMod;
    const { getFirestore, FieldValue } = firestoreMod;

    let app = getApps().length > 0 ? getApp() : null;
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
      FieldValue,
      configured: hasFullCredentials,
      projectId: serviceAccount?.projectId || FIREBASE_PROJECT_ID,
      databaseId: FIREBASE_DATABASE_ID,
      missingReason: hasFullCredentials
        ? null
        : 'Variables serveur Firebase Admin manquantes (configurez FIREBASE_SERVICE_ACCOUNT_KEY ou FIREBASE_CLIENT_EMAIL + FIREBASE_PRIVATE_KEY dans Vercel).',
    };

    return cachedServices;
  } catch (err) {
    return {
      app: null,
      auth: null,
      db: null,
      FieldValue: null,
      configured: false,
      projectId: FIREBASE_PROJECT_ID,
      databaseId: FIREBASE_DATABASE_ID,
      missingReason: `Initialisation Firebase Admin impossible : ${err?.message || 'erreur inconnue'}`,
    };
  }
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

  const { auth, missingReason } = await getAdminServices();
  if (!auth) {
    const err = new Error(missingReason || "Service d'authentification serveur indisponible.");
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
