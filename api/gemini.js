import { parseRequestBody, sendJson } from './_lib/http.js';

const MAX_INPUT_CHARS = 8000;
const MAX_SYSTEM_CHARS = 2000;

export default async function handler(req, res) {
  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }

  if (req.method !== 'POST') {
    return sendJson(res, 405, {
      success: false,
      error: 'Méthode HTTP non autorisée. Utilisez POST.',
    });
  }

  const apiKey = String(process.env.GEMINI_API_KEY || '').trim();
  if (!apiKey) {
    return sendJson(res, 503, {
      success: false,
      error: 'GEMINI_API_KEY non configurée côté serveur.',
    });
  }

  try {
    const body = await parseRequestBody(req);
    const rawText = typeof body.text === 'string' ? body.text : typeof body.prompt === 'string' ? body.prompt : '';
    const userText = rawText.trim();

    if (!userText) {
      return sendJson(res, 400, {
        success: false,
        error: 'Le champ "text" est requis.',
      });
    }

    if (userText.length > MAX_INPUT_CHARS) {
      return sendJson(res, 400, {
        success: false,
        error: `Le texte dépasse la limite autorisée (${MAX_INPUT_CHARS} caractères).`,
      });
    }

    const systemInstruction =
      typeof body.systemInstruction === 'string' && body.systemInstruction.trim()
        ? body.systemInstruction.trim().slice(0, MAX_SYSTEM_CHARS)
        : "Tu es un assistant utile, clair et concis pour ThiBoost. Réponds dans la langue de l'utilisateur.";

    const { GoogleGenAI } = await import('@google/genai');
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });

    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      input: userText,
      system_instruction: systemInstruction,
      store: false,
    });

    return sendJson(res, 200, {
      success: true,
      response: interaction.output_text || '',
    });
  } catch (err) {
    const rawBody = typeof err?.body === 'string' ? err.body : '';
    const msg = String(err?.message || '');
    const isInvalidKey =
      rawBody.includes('API_KEY_INVALID') ||
      msg.includes('API_KEY_INVALID') ||
      msg.includes('API key not valid');

    if (isInvalidKey) {
      return sendJson(res, 400, {
        success: false,
        error: 'Clé GEMINI_API_KEY invalide ou non configurée. Vérifiez la variable dans Vercel / Settings > Secrets.',
      });
    }

    const status = Number(err?.status) || 502;
    return sendJson(res, status >= 400 && status < 600 ? status : 502, {
      success: false,
      error: `Erreur lors de l’appel à l’API Gemini : ${msg ? msg.slice(0, 180) : 'erreur inconnue'}.`,
    });
  }
}
