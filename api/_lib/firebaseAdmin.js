import crypto from 'crypto';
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

const GOOGLE_SECURETOKEN_CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

let cachedCerts = null;
let cachedCertsExpiresAt = 0;

function base64UrlToBuffer(input) {
  const normalized = String(input || '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(padded, 'base64');
}

function parseMaxAgeSeconds(cacheControlHeader) {
  const match = String(cacheControlHeader || '').match(/max-age=(\d+)/i);
  const seconds = match ? Number(match[1]) : 3600;
  return Number.isFinite(seconds) && seconds > 60 ? seconds : 3600;
}

async function getGoogleSecureTokenCerts(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedCerts && now < cachedCertsExpiresAt) {
    return cachedCerts;
  }

  const resp = await fetch(GOOGLE_SECURETOKEN_CERTS_URL, {
    method: 'GET',
    signal: AbortSignal.timeout(8000),
  });
  if (!resp.ok) {
    throw new Error(`Impossible de récupérer les certificats Google Auth (HTTP ${resp.status}).`);
  }

  const certs = await resp.json();
  if (!certs || typeof certs !== 'object') {
    throw new Error('Format de certificats Google Auth invalide.');
  }

  const maxAgeSec = parseMaxAgeSeconds(resp.headers.get('cache-control'));
  cachedCerts = certs;
  cachedCertsExpiresAt = now + maxAgeSec * 1000;
  return cachedCerts;
}

/**
 * Verifies a Firebase Auth ID token using Node.js built-in crypto against Google's
 * official public X.509 certificates. Avoids importing firebase-admin/auth so Vercel
 * Node 20/22 never fails with ERR_REQUIRE_ESM from jwks-rsa -> jose.
 */
async function verifyFirebaseIdTokenLocally(idToken, expectedProjectId) {
  const parts = String(idToken || '').split('.');
  if (parts.length !== 3) {
    throw new Error('Format de jeton invalide.');
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  const header = JSON.parse(base64UrlToBuffer(headerB64).toString('utf8'));
  const payload = JSON.parse(base64UrlToBuffer(payloadB64).toString('utf8'));

  if (!header || header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid) {
    throw new Error('En-tête de jeton invalide.');
  }

  let certs = await getGoogleSecureTokenCerts(false);
  let certPem = certs[header.kid];
  if (!certPem) {
    certs = await getGoogleSecureTokenCerts(true);
    certPem = certs[header.kid];
  }
  if (!certPem) {
    throw new Error('Certificat de signature introuvable.');
  }

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  const isSignatureValid = verifier.verify(certPem, base64UrlToBuffer(signatureB64));
  if (!isSignatureValid) {
    throw new Error('Signature de jeton invalide.');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const expectedIssuer = `https://securetoken.google.com/${expectedProjectId}`;

  if (payload.aud !== expectedProjectId) {
    throw new Error('Audience du jeton invalide.');
  }
  if (payload.iss !== expectedIssuer) {
    throw new Error('Émetteur du jeton invalide.');
  }
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('Jeton expiré.');
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 300) {
    throw new Error('Horodatage de jeton invalide.');
  }
  if (typeof payload.sub !== 'string' || payload.sub.length === 0 || payload.sub.length > 128) {
    throw new Error('Identifiant utilisateur du jeton invalide.');
  }

  return {
    ...payload,
    uid: payload.sub,
  };
}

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
 * Lazily loads only firebase-admin/app and firebase-admin/firestore (never firebase-admin/auth)
 * so cold starts work cleanly on both Node 20 and Node 22 without jwks-rsa/jose ESM conflicts.
 */
export async function getAdminServices() {
  const serviceAccount = parseServiceAccountFromEnv();
  const hasFullCredentials = Boolean(serviceAccount);

  if (cachedServices && cachedServices.configured === hasFullCredentials) {
    return cachedServices;
  }

  if (!hasFullCredentials) {
    return {
      app: null,
      auth: null,
      db: null,
      FieldValue: null,
      configured: false,
      projectId: FIREBASE_PROJECT_ID,
      databaseId: FIREBASE_DATABASE_ID,
      missingReason:
        'Variables serveur Firebase Admin manquantes (configurez FIREBASE_SERVICE_ACCOUNT_KEY ou FIREBASE_CLIENT_EMAIL + FIREBASE_PRIVATE_KEY dans Vercel).',
    };
  }

  try {
    const appMod = await import('firebase-admin/app');
    const firestoreMod = await import('firebase-admin/firestore');

    const { initializeApp, getApps, getApp, cert } = appMod;
    const { getFirestore, FieldValue } = firestoreMod;

    let app = getApps().length > 0 ? getApp() : null;
    if (!app) {
      app = initializeApp({
        credential: cert(serviceAccount),
        projectId: serviceAccount.projectId,
      });
    }

    const db =
      FIREBASE_DATABASE_ID && FIREBASE_DATABASE_ID !== '(default)'
        ? getFirestore(app, FIREBASE_DATABASE_ID)
        : getFirestore(app);

    cachedServices = {
      app,
      auth: null,
      db,
      FieldValue,
      configured: true,
      projectId: serviceAccount.projectId || FIREBASE_PROJECT_ID,
      databaseId: FIREBASE_DATABASE_ID,
      missingReason: null,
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

  const serviceAccount = parseServiceAccountFromEnv();
  const expectedProjectId = serviceAccount?.projectId || FIREBASE_PROJECT_ID;

  try {
    const decoded = await verifyFirebaseIdTokenLocally(token, expectedProjectId);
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
