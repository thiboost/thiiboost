import crypto from 'crypto';
import {
  getAdminServices,
  verifyBearerUser,
  parseRawRequestBody,
  sendJson,
  safeTimingEqual,
  sanitizeDocId,
  resolveBaseUrl,
} from './_lib/firebaseAdmin.js';

const EXCHANGE_RATE_XAF = 600;
const MIN_DEPOSIT_XAF = 200;
const MAX_DEPOSIT_XAF = 5000000;
const ALLOWED_SASPAY_HOSTS = [
  'link.saspay.me',
  'pay.saspay.me',
  'saspay.me',
  'checkout.saspay.me',
  'app.saspay.me',
];
const CONFIRMED_SASPAY_STATUSES = new Set([
  'PAID',
  'SUCCESS',
  'COMPLETED',
  'APPROVED',
  'CONFIRMED',
  'SETTLED',
]);

function isConfirmedSasPayStatus(value) {
  return CONFIRMED_SASPAY_STATUSES.has(String(value || '').trim().toUpperCase());
}

const DEFAULT_SASPAY_PAYMENT_LINK = 'https://link.saspay.me/mmzrf_zfa_k';

function cleanEnvValue(value) {
  let clean = String(value || '').trim();
  if (
    (clean.startsWith('"') && clean.endsWith('"')) ||
    (clean.startsWith("'") && clean.endsWith("'"))
  ) {
    clean = clean.slice(1, -1).trim();
  }
  return clean;
}

function getSasPayConfig() {
  const rawKey = cleanEnvValue(process.env.SASPAY_API_KEY);
  const parsedKeys = rawKey
    .split(/[;\r\n,]+/)
    .map((k) => cleanEnvValue(k))
    .filter((k) => k.startsWith('sk_live_') || k.startsWith('sk_test_'));
  const liveKey = parsedKeys.find((k) => k.startsWith('sk_live_'));
  const apiKey = liveKey || parsedKeys[0] || rawKey;
  const webhookSecret = cleanEnvValue(process.env.SASPAY_WEBHOOK_SECRET);
  const paymentLink = cleanEnvValue(process.env.SASPAY_PAYMENT_LINK) || DEFAULT_SASPAY_PAYMENT_LINK;
  const defaultBase = apiKey.startsWith('sk_test_')
    ? 'https://sandbox-api.saspay.me/api/v1'
    : 'https://api.saspay.me/api/v1';
  const apiBaseUrl = (cleanEnvValue(process.env.SASPAY_API_BASE_URL) || defaultBase).replace(/\/+$/, '');
  return { apiKey, webhookSecret, paymentLink, apiBaseUrl };
}

function extractSasPayError(sasData) {
  if (!sasData || typeof sasData !== 'object') return '';
  if (typeof sasData.message === 'string' && sasData.message.trim()) return sasData.message.trim();
  if (typeof sasData.detail === 'string' && sasData.detail.trim()) return sasData.detail.trim();
  if (typeof sasData.error === 'string' && sasData.error.trim()) return sasData.error.trim();
  if (sasData.error && typeof sasData.error.message === 'string' && sasData.error.message.trim()) {
    return sasData.error.message.trim();
  }
  if (sasData.errors && typeof sasData.errors === 'object') {
    const firstKey = Object.keys(sasData.errors)[0];
    if (firstKey) {
      const val = sasData.errors[firstKey];
      const msg = Array.isArray(val) ? val[0] : val;
      if (typeof msg === 'string' && msg.trim()) return `${firstKey}: ${msg.trim()}`;
    }
  }
  return '';
}

function buildSasPayPaymentLinkUrl(paymentLink, { amountXAF, baseUSD, currency, checkoutId, email, phone, returnUrl }) {
  const target = new URL(paymentLink);
  const formattedAmount = currency === 'USD' ? String(Number(baseUSD.toFixed(2))) : String(amountXAF);
  target.searchParams.set('amount', formattedAmount);
  target.searchParams.set('currency', currency);
  target.searchParams.set('order_id', checkoutId);
  target.searchParams.set('checkout_id', checkoutId);
  target.searchParams.set('tx_ref', checkoutId);
  if (email) target.searchParams.set('email', email);
  if (phone) target.searchParams.set('phone', phone);
  target.searchParams.set('return_url', returnUrl);
  target.searchParams.set('redirect_url', returnUrl);
  return target.toString();
}

function isAllowedSasPayUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || '').trim());
    if (u.protocol !== 'https:') return false;
    const host = u.hostname.toLowerCase();
    return ALLOWED_SASPAY_HOSTS.some((allowed) => host === allowed || host.endsWith(`.${allowed}`));
  } catch {
    return false;
  }
}

function verifyWebhookSignature(req, rawBody, webhookSecret) {
  if (!webhookSecret) return false;
  const sigHeader = String(
    req.headers?.['x-saspay-signature'] ||
      req.headers?.['x-webhook-signature'] ||
      req.headers?.['x-signature'] ||
      ''
  ).trim();
  if (!sigHeader) return false;

  const cleanSig = sigHeader.replace(/^sha256=/i, '');
  const expectedHex = crypto
    .createHmac('sha256', webhookSecret)
    .update(rawBody, 'utf8')
    .digest('hex');

  return safeTimingEqual(cleanSig.toLowerCase(), expectedHex.toLowerCase());
}

async function verifyPaymentDirectlyWithSasPay({ apiBaseUrl, apiKey, checkout, transactionId }) {
  const sessionId = String(checkout.providerSessionId || '').trim();

  // 1. Verify checkout session status directly with SasPay
  if (sessionId && sessionId !== checkout.checkoutId) {
    const resp = await fetch(
      `${apiBaseUrl}/checkout-sessions/${encodeURIComponent(sessionId)}/status/`,
      {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(10000),
      }
    );

    const apiData = await resp.json().catch(() => null);
    const payload = apiData?.data || apiData || {};
    const status = String(payload?.status || '').toUpperCase();
    const txStatus = String(payload?.transaction_status || '').toUpperCase();

    if (resp.ok && (isConfirmedSasPayStatus(status) || isConfirmedSasPayStatus(txStatus))) {
      const metaCheckoutId = String(
        payload?.metadata?.checkoutId || payload?.external_reference || ''
      ).trim();
      if (metaCheckoutId && metaCheckoutId !== checkout.checkoutId) {
        return {
          confirmed: false,
          status: 'REF_MISMATCH',
          message: 'Cette session SasPay ne correspond pas à votre paiement.',
        };
      }

      const paidCur = String(payload?.currency || '').toUpperCase();
      const paidAmt = Number(payload?.net_amount || payload?.requested_amount || payload?.amount || 0);
      if (paidAmt > 0) {
        if (paidCur === 'USD' && paidAmt + 0.05 < Number(checkout.baseUSD || 0)) {
          return {
            confirmed: false,
            status: 'AMOUNT_MISMATCH',
            message: 'Montant USD inférieur au montant attendu.',
          };
        }
        if ((paidCur === 'XAF' || paidCur === 'XOF') && paidAmt < Number(checkout.amountXAF || 0) * 0.92) {
          return {
            confirmed: false,
            status: 'AMOUNT_MISMATCH',
            message: 'Montant FCFA inférieur au montant attendu.',
          };
        }
      }

      const providerTxId = String(
        payload?.transaction_id || payload?.transaction_reference || sessionId
      ).trim();
      return {
        confirmed: true,
        status: 'PAID',
        providerTxId,
        paidAmount: paidAmt,
        paidCurrency: paidCur || checkout.currency || 'XAF',
      };
    }

    if (!transactionId) {
      return {
        confirmed: false,
        status: status || txStatus || 'PENDING',
        message: 'Paiement encore en attente de confirmation par SasPay.',
      };
    }
  }

  // 2. Verify explicit transaction ID directly with SasPay
  const cleanTx = String(transactionId || '').trim();
  if (cleanTx) {
    const resp = await fetch(
      `${apiBaseUrl}/payments/${encodeURIComponent(cleanTx)}/verify/`,
      {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(10000),
      }
    );

    const apiData = await resp.json().catch(() => null);
    const payload = apiData?.data || apiData || {};
    const status = String(payload?.status || '').toUpperCase();

    if (resp.ok && isConfirmedSasPayStatus(status)) {
      const metaCheckoutId = String(
        payload?.metadata?.checkoutId || payload?.external_reference || ''
      ).trim();
      const payloadSession = String(payload?.checkout_session || payload?.session_id || '').trim();
      const belongs =
        metaCheckoutId === checkout.checkoutId ||
        (Boolean(sessionId) && payloadSession === sessionId);

      if (!belongs) {
        return {
          confirmed: false,
          status: 'REF_MISMATCH',
          message: 'Cette transaction SasPay ne correspond pas à votre session de paiement.',
        };
      }

      const paidCur = String(payload?.currency || '').toUpperCase();
      const paidAmt = Number(payload?.net_amount || payload?.requested_amount || payload?.amount || 0);
      if (paidAmt > 0) {
        if (paidCur === 'USD' && paidAmt + 0.05 < Number(checkout.baseUSD || 0)) {
          return {
            confirmed: false,
            status: 'AMOUNT_MISMATCH',
            message: 'Montant USD inférieur au montant attendu.',
          };
        }
        if ((paidCur === 'XAF' || paidCur === 'XOF') && paidAmt < Number(checkout.amountXAF || 0) * 0.92) {
          return {
            confirmed: false,
            status: 'AMOUNT_MISMATCH',
            message: 'Montant FCFA inférieur au montant attendu.',
          };
        }
      }

      const providerTxId = String(payload?.transaction_id || payload?.id || cleanTx).trim();
      return {
        confirmed: true,
        status: 'PAID',
        providerTxId,
        paidAmount: paidAmt,
        paidCurrency: paidCur || checkout.currency || 'XAF',
      };
    }

    return {
      confirmed: false,
      status: status || 'PENDING',
      message: 'Transaction non encore confirmée par SasPay.',
    };
  }

  return {
    confirmed: false,
    status: 'PENDING',
    message: 'Paiement non encore confirmé par SasPay.',
  };
}

async function creditCheckoutAtomically(db, FieldValue, { checkoutId, providerTxId, verification }) {
  const safeTxDocId = sanitizeDocId(`saspay_${providerTxId}`, 'saspay');
  const checkoutRef = db.collection('payment_checkouts').doc(checkoutId);
  const processedRef = db.collection('processed_payments').doc(safeTxDocId);

  return await db.runTransaction(async (tx) => {
    const checkoutSnap = await tx.get(checkoutRef);
    if (!checkoutSnap.exists) {
      const err = new Error('Session de paiement introuvable.');
      err.status = 404;
      throw err;
    }

    const checkout = checkoutSnap.data() || {};
    const userRef = db.collection('users').doc(checkout.userId);
    const userSnap = await tx.get(userRef);

    // Double-credit guard #1: checkout document already credited
    if (checkout.credited === true || checkout.status === 'CREDITED') {
      return {
        alreadyCredited: true,
        reason: 'checkout_already_credited',
        creditedUSD: Number(checkout.baseUSD || 0),
        providerTxId: checkout.providerTxId || providerTxId,
        newBalanceUSD: Number(userSnap.data()?.walletBalanceUSD || 0),
      };
    }

    // Double-credit guard #2: SasPay transaction ID already consumed
    const processedSnap = await tx.get(processedRef);
    if (processedSnap.exists) {
      return {
        alreadyCredited: true,
        reason: 'transaction_already_processed',
        creditedUSD: 0,
        providerTxId,
        newBalanceUSD: Number(userSnap.data()?.walletBalanceUSD || 0),
      };
    }

    if (!userSnap.exists) {
      const err = new Error('Compte utilisateur introuvable.');
      err.status = 404;
      throw err;
    }

    const creditUSD = Number(checkout.baseUSD || 0);
    if (!Number.isFinite(creditUSD) || creditUSD <= 0) {
      const err = new Error('Montant à créditer invalide.');
      err.status = 400;
      throw err;
    }

    const nowIso = new Date().toISOString();
    const txId = `dep_${crypto.randomUUID()}`;
    const ledgerRef = db.collection('transactions').doc(txId);
    const currentBalance = Number(userSnap.data()?.walletBalanceUSD || 0);
    const newBalanceUSD = Number((currentBalance + creditUSD).toFixed(4));

    tx.set(processedRef, {
      provider: 'saspay',
      providerTxId,
      checkoutId,
      userId: checkout.userId,
      amountXAF: Number(checkout.amountXAF || 0),
      amountUSD: creditUSD,
      paidAmount: verification.paidAmount || null,
      paidCurrency: verification.paidCurrency || checkout.currency || 'XAF',
      creditedAt: nowIso,
    });

    tx.update(checkoutRef, {
      credited: true,
      status: 'CREDITED',
      providerTxId,
      creditedAt: nowIso,
      updatedAt: nowIso,
    });

    tx.update(userRef, {
      walletBalanceUSD: FieldValue.increment(creditUSD),
      updatedAt: nowIso,
    });

    tx.set(ledgerRef, {
      id: txId,
      userId: checkout.userId,
      type: 'Deposit',
      method: 'SasPay',
      status: 'Completed',
      amountUSD: creditUSD,
      amountXAF: Number(checkout.amountXAF || 0),
      checkoutId,
      providerTxId,
      description: `Recharge SasPay (${Number(checkout.amountXAF || 0).toLocaleString('fr-FR')} FCFA)`,
      createdAt: nowIso,
    });

    return {
      alreadyCredited: false,
      creditedUSD: creditUSD,
      providerTxId,
      newBalanceUSD,
    };
  });
}

export default async function handler(req, res) {
  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }

  const { apiKey, webhookSecret, paymentLink, apiBaseUrl } = getSasPayConfig();
  const hasValidPaymentLink = Boolean(paymentLink && isAllowedSasPayUrl(paymentLink));
  if (!apiKey && !hasValidPaymentLink) {
    return sendJson(res, 503, {
      success: false,
      error: 'SASPAY_API_KEY (ou SASPAY_PAYMENT_LINK) non configurée côté serveur.',
    });
  }

  const adminServices = await getAdminServices();
  if (!adminServices.configured || !adminServices.db) {
    return sendJson(res, 503, {
      success: false,
      error: adminServices.missingReason,
    });
  }
  const db = adminServices.db;
  const FieldValue = adminServices.FieldValue;

  try {
    let rawBody = '';
    let body = {};
    if (req.method === 'GET') {
      body = req.query || {};
    } else if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
      body = req.body;
      rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body);
    } else {
      rawBody = await parseRawRequestBody(req);
      const trimmed = rawBody.trim();
      if (trimmed) {
        try {
          body = JSON.parse(trimmed);
        } catch {
          body = Object.fromEntries(new URLSearchParams(trimmed).entries());
        }
      }
    }
    const isSignedWebhook = verifyWebhookSignature(req, rawBody, webhookSecret);
    const action = String(
      body.action || req.query?.action || (isSignedWebhook ? 'verify' : '')
    )
      .trim()
      .toLowerCase();

    // CREATE PAYMENT CHECKOUT SESSION
    if (action === 'create') {
      if (req.method !== 'POST') {
        return sendJson(res, 405, { success: false, error: 'Utilisez POST pour créer un paiement.' });
      }

      const user = await verifyBearerUser(req);
      let amountXAF = Number(body.amountXAF || 0);
      if (!amountXAF && body.amountUSD) {
        amountXAF = Math.round(Number(body.amountUSD) * EXCHANGE_RATE_XAF);
      }

      if (!Number.isFinite(amountXAF) || amountXAF < MIN_DEPOSIT_XAF || amountXAF > MAX_DEPOSIT_XAF) {
        return sendJson(res, 400, {
          success: false,
          error: `Montant invalide (${MIN_DEPOSIT_XAF} FCFA à ${MAX_DEPOSIT_XAF.toLocaleString('fr-FR')} FCFA).`,
        });
      }

      amountXAF = Math.round(amountXAF);
      const baseUSD = Number((amountXAF / EXCHANGE_RATE_XAF).toFixed(4));
      const currency = String(body.currency || 'XAF').toUpperCase() === 'USD' ? 'USD' : 'XAF';
      const country = String(body.country || 'CM').toUpperCase().slice(0, 2);
      const phone = String(body.phone || '').replace(/[^\d+]/g, '').slice(0, 20);
      const idempotencyKey = body.idempotencyKey
        ? sanitizeDocId(String(body.idempotencyKey), 'idem')
        : '';

      // Prevent duplicate pending checkout creation on double-click / retry
      if (idempotencyKey) {
        const existingSnap = await db
          .collection('payment_checkouts')
          .where('userId', '==', user.uid)
          .where('idempotencyKey', '==', idempotencyKey)
          .limit(1)
          .get();

        if (!existingSnap.empty) {
          const existing = existingSnap.docs[0].data() || {};
          if (existing.checkoutUrl && existing.status === 'PENDING') {
            return sendJson(res, 200, {
              success: true,
              reused: true,
              checkoutId: existing.checkoutId,
              sessionId: existing.providerSessionId,
              checkout_url: existing.checkoutUrl,
              amountXAF: existing.amountXAF,
              baseUSD: existing.baseUSD,
              status: existing.status,
            });
          }
        }
      }

      const checkoutId = `chk_${crypto.randomUUID()}`;
      const baseUrl = resolveBaseUrl(req);
      const returnUrl = `${baseUrl}/?payment_provider=saspay&payment_checkout=${encodeURIComponent(checkoutId)}`;
      const sasAmount = currency === 'USD' ? baseUSD : amountXAF;

      const customerEmail = user.email || 'client@thiboost.online';
      const customerName = user.name || (user.email ? user.email.split('@')[0] : 'Client ThiBoost');

      let checkoutUrl = '';
      let providerSessionId = '';
      let lastUpstreamError = '';

      if (apiKey) {
        const amountCandidates =
          currency === 'USD'
            ? [sasAmount.toFixed(2)]
            : [sasAmount.toFixed(2), String(Math.round(sasAmount))];

        for (let i = 0; i < amountCandidates.length; i += 1) {
          const payload = {
            amount: amountCandidates[i],
            currency,
            country,
            description: `Recharge ThiBoost (${checkoutId})`,
            customer_email: customerEmail,
            customer_name: customerName,
            return_url: returnUrl,
            metadata: {
              checkoutId,
              userId: user.uid,
            },
          };
          if (phone) {
            payload.customer_phone = phone;
          }

          const sasRes = await fetch(`${apiBaseUrl}/checkout-sessions/`, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${apiKey}`,
              'Content-Type': 'application/json',
              Accept: 'application/json',
            },
            body: JSON.stringify(payload),
            signal: AbortSignal.timeout(12000),
          });

          const sasData = await sasRes.json().catch(() => null);
          const sess = sasData?.data || sasData || {};
          const candidateUrl = String(sess?.checkout_url || sess?.payment_link || '').trim();
          if (sasRes.ok && candidateUrl && isAllowedSasPayUrl(candidateUrl)) {
            checkoutUrl = candidateUrl;
            providerSessionId = String(sess?.id || sess?.slug || '').trim();
            break;
          }

          lastUpstreamError = extractSasPayError(sasData) || `HTTP ${sasRes.status}`;
          if (sasRes.status !== 400 && sasRes.status !== 422) {
            break;
          }
        }
      }

      if (!checkoutUrl && hasValidPaymentLink) {
        checkoutUrl = buildSasPayPaymentLinkUrl(paymentLink, {
          amountXAF,
          baseUSD,
          currency,
          checkoutId,
          email: customerEmail,
          phone,
          returnUrl,
        });
        providerSessionId = checkoutId;
      }

      if (!checkoutUrl || !isAllowedSasPayUrl(checkoutUrl)) {
        return sendJson(res, 502, {
          success: false,
          error:
            lastUpstreamError ||
            'SasPay n’a pas retourné d’URL de paiement valide. Vérifiez SASPAY_API_KEY sur Vercel.',
        });
      }

      const nowIso = new Date().toISOString();
      await db.collection('payment_checkouts').doc(checkoutId).set({
        checkoutId,
        userId: user.uid,
        userEmail: user.email || '',
        provider: 'saspay',
        providerSessionId: providerSessionId || checkoutId,
        amountXAF,
        baseUSD,
        currency,
        checkoutUrl,
        status: 'PENDING',
        credited: false,
        idempotencyKey: idempotencyKey || null,
        createdAt: nowIso,
        updatedAt: nowIso,
      });

      return sendJson(res, 200, {
        success: true,
        checkoutId,
        sessionId: providerSessionId || checkoutId,
        checkout_url: checkoutUrl,
        amountXAF,
        baseUSD,
        status: 'PENDING',
      });
    }

    // VERIFY PAYMENT & CREDIT WALLET (EXACTLY ONCE)
    if (action === 'verify' || action === 'webhook') {
      let user = null;
      if (!isSignedWebhook) {
        user = await verifyBearerUser(req);
      }

      const payloadData = body?.data || body || {};
      const checkoutId = String(
        body.checkoutId ||
          req.query?.checkoutId ||
          payloadData?.metadata?.checkoutId ||
          payloadData?.external_reference ||
          ''
      ).trim();

      if (!checkoutId) {
        return sendJson(res, 400, {
          success: false,
          error: 'Paramètre checkoutId requis.',
        });
      }

      const checkoutSnap = await db.collection('payment_checkouts').doc(checkoutId).get();
      if (!checkoutSnap.exists) {
        return sendJson(res, 404, {
          success: false,
          error: 'Session de paiement introuvable.',
        });
      }

      const checkout = checkoutSnap.data() || {};
      if (!isSignedWebhook && checkout.userId !== user.uid) {
        return sendJson(res, 403, {
          success: false,
          error: 'Vous ne pouvez pas vérifier le paiement d’un autre utilisateur.',
        });
      }

      // Already credited? Immediately return without calling SasPay or crediting again
      if (checkout.credited === true || checkout.status === 'CREDITED') {
        return sendJson(res, 200, {
          success: true,
          alreadyCredited: true,
          status: 'CREDITED',
          checkoutId,
          providerTxId: checkout.providerTxId || null,
          creditedUSD: Number(checkout.baseUSD || 0),
        });
      }

      // Mandatory server-side re-verification against SasPay API (even for webhooks)
      const transactionId = String(
        body.transactionId ||
          body.reference ||
          req.query?.transactionId ||
          payloadData?.transaction_id ||
          payloadData?.id ||
          ''
      ).trim();

      if (!apiKey) {
        return sendJson(res, 503, {
          success: false,
          error: 'SASPAY_API_KEY requise côté serveur pour vérifier et créditer ce paiement.',
        });
      }

      const verification = await verifyPaymentDirectlyWithSasPay({
        apiBaseUrl,
        apiKey,
        checkout,
        transactionId,
      });

      if (!verification.confirmed) {
        return sendJson(res, verification.status === 'REF_MISMATCH' || verification.status === 'AMOUNT_MISMATCH' ? 409 : 202, {
          success: false,
          status: verification.status,
          checkoutId,
          message: verification.message || 'Paiement non confirmé par SasPay.',
        });
      }

      const creditResult = await creditCheckoutAtomically(db, FieldValue, {
        checkoutId,
        providerTxId: verification.providerTxId,
        verification,
      });

      return sendJson(res, 200, {
        success: true,
        alreadyCredited: creditResult.alreadyCredited,
        status: 'CREDITED',
        checkoutId,
        providerTxId: creditResult.providerTxId,
        creditedUSD: creditResult.creditedUSD,
        newBalanceUSD: creditResult.newBalanceUSD,
      });
    }

    return sendJson(res, 400, {
      success: false,
      error: 'Action SasPay invalide. Utilisez "create" ou "verify".',
    });
  } catch (err) {
    return sendJson(res, err?.status || 500, {
      success: false,
      error: err?.message || 'Erreur serveur SasPay.',
    });
  }
}
