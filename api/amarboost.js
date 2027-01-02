import crypto from 'crypto';
import {
  getAdminServices,
  verifyBearerUser,
  isUserAdmin,
  parseRequestBody,
  sendJson,
} from './_lib/firebaseAdmin.js';

const DEFAULT_AMARBOOST_URL = 'https://amarboost.com/api/v2';
const ALLOWED_ACTIONS = new Set([
  'services',
  'add',
  'status',
  'refill',
  'refill_status',
  'balance',
  'cancel',
]);

const CATALOG_CACHE_TTL_MS = 60 * 1000;
let catalogCache = { fetchedAt: 0, services: [] };

function getAmarBoostConfig() {
  const apiKey = String(process.env.AMARBOOST_API_KEY || '').trim();
  const rawUrl = String(process.env.AMARBOOST_API_URL || DEFAULT_AMARBOOST_URL).trim();
  let apiUrl = DEFAULT_AMARBOOST_URL;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      apiUrl = parsed.toString();
    }
  } catch {
    apiUrl = DEFAULT_AMARBOOST_URL;
  }

  const parsedMargin = Number(process.env.AMARBOOST_MARGIN_MULTIPLIER || 5);
  const marginMultiplier = Number.isFinite(parsedMargin) && parsedMargin >= 1 ? parsedMargin : 5;

  return { apiKey, apiUrl, marginMultiplier };
}

function isValidHttpUrl(value) {
  try {
    const u = new URL(String(value || '').trim());
    return u.protocol === 'https:' || u.protocol === 'http:';
  } catch {
    return false;
  }
}

async function callAmarBoost(apiUrl, apiKey, action, params = {}) {
  const form = new URLSearchParams();
  form.set('key', apiKey);
  form.set('action', action);

  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v).trim() !== '') {
      form.set(k, String(v));
    }
  }

  const response = await fetch(apiUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: form.toString(),
    signal: AbortSignal.timeout(15000),
  });

  const text = await response.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = { error: text ? text.slice(0, 300) : `Réponse invalide AmarBoost (HTTP ${response.status})` };
  }

  return { ok: response.ok, status: response.status, data };
}

async function getAuthoritativeCatalog(apiUrl, apiKey) {
  const now = Date.now();
  if (catalogCache.services.length > 0 && now - catalogCache.fetchedAt < CATALOG_CACHE_TTL_MS) {
    return catalogCache.services;
  }

  const result = await callAmarBoost(apiUrl, apiKey, 'services');
  if (!result.ok || !Array.isArray(result.data)) {
    const msg = result.data?.error || 'Impossible de récupérer le catalogue AmarBoost.';
    const err = new Error(String(msg));
    err.status = 502;
    throw err;
  }

  catalogCache = {
    fetchedAt: now,
    services: result.data,
  };
  return result.data;
}

async function refundOrderAtomically(db, FieldValue, { orderId, userId, chargeUSD, providerError }) {
  const refundTxId = `ref_${crypto.randomUUID()}`;
  const orderRef = db.collection('orders').doc(orderId);
  const userRef = db.collection('users').doc(userId);
  const refundTxRef = db.collection('transactions').doc(refundTxId);

  return await db.runTransaction(async (tx) => {
    const orderSnap = await tx.get(orderRef);
    const userSnap = await tx.get(userRef);

    if (!orderSnap.exists) {
      return { refunded: false, newBalanceUSD: Number(userSnap.data()?.walletBalanceUSD || 0) };
    }

    const orderData = orderSnap.data() || {};
    if (orderData.refunded === true) {
      return { refunded: true, alreadyRefunded: true, newBalanceUSD: Number(userSnap.data()?.walletBalanceUSD || 0) };
    }

    const currentBalance = Number(userSnap.data()?.walletBalanceUSD || 0);
    const newBalanceUSD = Number((currentBalance + chargeUSD).toFixed(4));
    const nowIso = new Date().toISOString();

    tx.update(userRef, {
      walletBalanceUSD: FieldValue.increment(chargeUSD),
      updatedAt: nowIso,
    });

    tx.update(orderRef, {
      status: 'Canceled',
      refunded: true,
      refundTxId,
      providerError: String(providerError || 'Commande refusée par AmarBoost').slice(0, 500),
      updatedAt: nowIso,
    });

    tx.set(refundTxRef, {
      id: refundTxId,
      userId,
      type: 'Refund',
      status: 'Completed',
      amountUSD: chargeUSD,
      orderId,
      description: `Remboursement automatique commande #${orderId} (refus AmarBoost)`,
      createdAt: nowIso,
    });

    return { refunded: true, alreadyRefunded: false, newBalanceUSD };
  });
}

export default async function handler(req, res) {
  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }

  const { apiKey, apiUrl, marginMultiplier } = getAmarBoostConfig();
  if (!apiKey) {
    return sendJson(res, 503, {
      success: false,
      error: 'AMARBOOST_API_KEY non configurée côté serveur.',
    });
  }

  const body = req.method === 'GET' ? req.query || {} : await parseRequestBody(req);
  const action = String(body.action || req.query?.action || '').trim().toLowerCase();

  if (!ALLOWED_ACTIONS.has(action)) {
    return sendJson(res, 400, {
      success: false,
      error: `Action AmarBoost non autorisée : "${action || 'vide'}".`,
    });
  }

  if (req.method !== 'POST' && !(req.method === 'GET' && action === 'services')) {
    return sendJson(res, 405, {
      success: false,
      error: 'Méthode HTTP non autorisée. Utilisez POST.',
    });
  }

  try {
    // Public read-only catalog with server-side margin applied
    if (action === 'services') {
      const services = await getAuthoritativeCatalog(apiUrl, apiKey);
      const sanitized = services.map((s) => {
        const providerRate = Number(s.rate || 0);
        const clientRate = Number((providerRate * marginMultiplier).toFixed(4));
        return {
          service: Number(s.service),
          name: String(s.name || ''),
          type: String(s.type || 'Default'),
          category: String(s.category || ''),
          rate: clientRate,
          min: Number(s.min || 10),
          max: Number(s.max || 10000),
          refill: Boolean(s.refill),
          cancel: Boolean(s.cancel),
        };
      });
      return sendJson(res, 200, { success: true, services: sanitized });
    }

    // All non-catalog actions require a verified Google/Firebase user
    const user = await verifyBearerUser(req);
    const adminServices = await getAdminServices();

    // Admin-only actions
    if (action === 'balance' || action === 'cancel') {
      if (!adminServices.configured || !adminServices.db) {
        return sendJson(res, 503, {
          success: false,
          error: adminServices.missingReason,
        });
      }
      const admin = await isUserAdmin(user, adminServices.db);
      if (!admin) {
        return sendJson(res, 403, {
          success: false,
          error: 'Accès réservé aux administrateurs.',
        });
      }

      const params = action === 'cancel' ? { orders: body.orders || body.order } : {};
      const result = await callAmarBoost(apiUrl, apiKey, action, params);
      return sendJson(res, result.ok ? 200 : 502, {
        success: result.ok && !result.data?.error,
        data: result.data,
      });
    }

    // Status / Refill / Refill Status (authenticated user)
    if (action === 'status' || action === 'refill' || action === 'refill_status') {
      const params = {};
      if (action === 'status') {
        if (body.orders) params.orders = String(body.orders).trim();
        else if (body.order) params.order = String(body.order).trim();
        else return sendJson(res, 400, { success: false, error: 'Paramètre "order" requis.' });
      } else if (action === 'refill') {
        if (!body.order) return sendJson(res, 400, { success: false, error: 'Paramètre "order" requis.' });
        params.order = String(body.order).trim();
      } else if (action === 'refill_status') {
        if (!body.refill) return sendJson(res, 400, { success: false, error: 'Paramètre "refill" requis.' });
        params.refill = String(body.refill).trim();
      }

      const result = await callAmarBoost(apiUrl, apiKey, action, params);
      return sendJson(res, result.ok && !result.data?.error ? 200 : 400, {
        success: result.ok && !result.data?.error,
        data: result.data,
      });
    }

    // action === 'add': authenticated + Firestore balance check + atomic debit + auto-refund on rejection
    if (action === 'add') {
      if (!adminServices.configured || !adminServices.db) {
        return sendJson(res, 503, {
          success: false,
          error: adminServices.missingReason,
        });
      }

      const serviceId = Number(body.service);
      const quantity = Number(body.quantity);
      const link = String(body.link || '').trim();

      if (!Number.isInteger(serviceId) || serviceId <= 0) {
        return sendJson(res, 400, { success: false, error: 'ID de service invalide.' });
      }
      if (!Number.isInteger(quantity) || quantity <= 0) {
        return sendJson(res, 400, { success: false, error: 'Quantité invalide.' });
      }
      if (!isValidHttpUrl(link)) {
        return sendJson(res, 400, { success: false, error: 'Lien cible invalide (http:// ou https:// requis).' });
      }

      // Compute authoritative price server-side (never trust client price)
      const catalog = await getAuthoritativeCatalog(apiUrl, apiKey);
      const serviceDef = catalog.find((s) => Number(s.service) === serviceId);
      if (!serviceDef) {
        return sendJson(res, 404, { success: false, error: `Service #${serviceId} introuvable chez AmarBoost.` });
      }

      const minQty = Math.max(1, Number(serviceDef.min || 1));
      const maxQty = Math.max(minQty, Number(serviceDef.max || 1000000));
      if (quantity < minQty || quantity > maxQty) {
        return sendJson(res, 400, {
          success: false,
          error: `Quantité hors limites pour ce service (${minQty} à ${maxQty}).`,
        });
      }

      const providerRate = Number(serviceDef.rate || 0);
      if (!Number.isFinite(providerRate) || providerRate <= 0) {
        return sendJson(res, 400, { success: false, error: 'Tarif fournisseur invalide pour ce service.' });
      }

      const chargeUSD = Number(((providerRate * marginMultiplier * quantity) / 1000).toFixed(4));
      if (!Number.isFinite(chargeUSD) || chargeUSD <= 0) {
        return sendJson(res, 400, { success: false, error: 'Montant de commande invalide.' });
      }

      const db = adminServices.db;
      const FieldValue = adminServices.FieldValue;
      const orderId = `ord_${crypto.randomUUID()}`;
      const debitTxId = `tx_${crypto.randomUUID()}`;
      const userRef = db.collection('users').doc(user.uid);
      const orderRef = db.collection('orders').doc(orderId);
      const debitTxRef = db.collection('transactions').doc(debitTxId);

      // Step 1: Atomic Firestore check & reserve (prevents double-spend race conditions)
      let reservedBalanceUSD = 0;
      try {
        await db.runTransaction(async (tx) => {
          const userSnap = await tx.get(userRef);
          if (!userSnap.exists) {
            const err = new Error('Profil utilisateur introuvable dans Firestore.');
            err.status = 404;
            throw err;
          }

          const currentBalance = Number(userSnap.data()?.walletBalanceUSD || 0);
          if (!Number.isFinite(currentBalance) || currentBalance < chargeUSD) {
            const err = new Error(
              `Solde insuffisant. Requis : $${chargeUSD.toFixed(4)}, disponible : $${Math.max(0, currentBalance).toFixed(4)}.`
            );
            err.status = 402;
            throw err;
          }

          const nowIso = new Date().toISOString();
          reservedBalanceUSD = Number((currentBalance - chargeUSD).toFixed(4));

          tx.update(userRef, {
            walletBalanceUSD: FieldValue.increment(-chargeUSD),
            updatedAt: nowIso,
          });

          tx.set(orderRef, {
            id: orderId,
            userId: user.uid,
            userEmail: user.email || '',
            provider: 'amarboost',
            serviceId,
            serviceName: String(serviceDef.name || `Service #${serviceId}`),
            link,
            quantity,
            providerRate,
            chargeUSD,
            status: 'Pending',
            refunded: false,
            debitTxId,
            createdAt: nowIso,
            updatedAt: nowIso,
          });
        });
      } catch (txErr) {
        return sendJson(res, txErr?.status || 500, {
          success: false,
          error: txErr?.message || 'Erreur lors de la vérification du solde.',
        });
      }

      // Step 2: Call AmarBoost POST application/x-www-form-urlencoded
      let providerRes;
      try {
        providerRes = await callAmarBoost(apiUrl, apiKey, 'add', {
          service: serviceId,
          link,
          quantity,
          comments: body.comments,
          runs: body.runs,
          interval: body.interval,
        });
      } catch (networkErr) {
        const refundResult = await refundOrderAtomically(db, FieldValue, {
          orderId,
          userId: user.uid,
          chargeUSD,
          providerError: networkErr?.message || 'Délai dépassé ou AmarBoost inaccessible',
        });
        return sendJson(res, 502, {
          success: false,
          refunded: refundResult.refunded,
          orderId,
          newBalanceUSD: refundResult.newBalanceUSD,
          error: "AmarBoost n'a pas répondu. Votre solde a été automatiquement remboursé.",
        });
      }

      const accepted =
        providerRes.ok &&
        providerRes.data &&
        !providerRes.data.error &&
        providerRes.data.order !== undefined &&
        providerRes.data.order !== null &&
        String(providerRes.data.order).trim() !== '';

      // Step 3A: AmarBoost refused -> automatic atomic refund
      if (!accepted) {
        const providerError =
          providerRes.data?.error || `Commande refusée par AmarBoost (HTTP ${providerRes.status}).`;
        const refundResult = await refundOrderAtomically(db, FieldValue, {
          orderId,
          userId: user.uid,
          chargeUSD,
          providerError,
        });
        return sendJson(res, 400, {
          success: false,
          refunded: refundResult.refunded,
          orderId,
          newBalanceUSD: refundResult.newBalanceUSD,
          error: `${providerError} — Votre solde a été automatiquement remboursé.`,
        });
      }

      // Step 3B: AmarBoost accepted -> finalize order & debit transaction ledger
      const providerOrderId = String(providerRes.data.order).trim();
      const nowIso = new Date().toISOString();
      const batch = db.batch();
      batch.update(orderRef, {
        providerOrderId,
        status: 'In Progress',
        updatedAt: nowIso,
      });
      batch.set(debitTxRef, {
        id: debitTxId,
        userId: user.uid,
        type: 'Order',
        status: 'Completed',
        amountUSD: -chargeUSD,
        orderId,
        providerOrderId,
        description: `Commande AmarBoost #${providerOrderId} (${serviceDef.name || `Service #${serviceId}`})`,
        createdAt: nowIso,
      });
      await batch.commit();

      return sendJson(res, 200, {
        success: true,
        order: providerOrderId,
        orderId,
        chargeUSD,
        newBalanceUSD: reservedBalanceUSD,
      });
    }

    return sendJson(res, 400, { success: false, error: 'Action non prise en charge.' });
  } catch (err) {
    return sendJson(res, err?.status || 500, {
      success: false,
      error: err?.message || 'Erreur serveur AmarBoost.',
    });
  }
}
