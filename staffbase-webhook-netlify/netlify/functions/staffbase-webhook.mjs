// netlify/functions/staffbase-webhook.mjs
// Netlify Function: receives the Staffbase form webhook (form.submission.created),
// verifies the signature, and creates a news post from the submission:
//   form "Title" field         -> post title
//   form "Content Body" field  -> post body
//
// Deployed at:  https://<your-site>.netlify.app/webhooks/staffbase
// Config:       environment variables set in the Netlify UI (see README.md)

import crypto from 'node:crypto';
import { getStore } from '@netlify/blobs';

export const config = {
  path: '/webhooks/staffbase',
};

// Field IDs from the "CM News Submission Form" webhook schema.
// Staffbase says these IDs never change, even when the form is edited.
const DEFAULT_TITLE_QUESTION_ID = 'question-479f1d67-ab10-440d-a9a1-8088e4d7481e'; // "Title"
const DEFAULT_BODY_QUESTION_ID = 'question-b486302d-15bb-4920-ac35-fb5d8f662d02'; // "Content Body"

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

function env(name, fallback) {
  const raw = globalThis.Netlify?.env.get(name) ?? process.env[name];
  const value = typeof raw === 'string' ? raw.trim() : raw; // pasted values often carry spaces or line breaks
  return value === undefined || value === '' ? fallback : value;
}

function loadConfig() {
  const cfg = {
    signingSecret: env('STAFFBASE_SIGNING_SECRET'),
    apiToken: env('STAFFBASE_API_TOKEN'),
    apiBaseUrl: (env('STAFFBASE_API_BASE_URL') || '').replace(/\/+$/, ''),
    channelId: env('STAFFBASE_CHANNEL_ID'),
    triggerEvents: env('TRIGGER_EVENTS', 'form.submission.created')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    titleQuestionId: env('TITLE_QUESTION_ID', DEFAULT_TITLE_QUESTION_ID),
    bodyQuestionId: env('BODY_QUESTION_ID', DEFAULT_BODY_QUESTION_ID),
    publish: env('PUBLISH_POSTS') === 'true',
    locale: env('POST_LOCALE', 'en_US'),
    toleranceSec: Number(env('SIGNATURE_TOLERANCE_SECONDS', 300)),
  };
  cfg.missing = ['signingSecret', 'apiToken', 'apiBaseUrl', 'channelId'].filter((k) => !cfg[k]);
  return cfg;
}

// ---------------------------------------------------------------------------
// Signature verification
//
// Format: t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<raw body>">
// Staffbase's outbound webhooks send this in "Webhook-Signature". The form
// webhook uses X-Staffbase-Webhook-* headers, so that name is checked too.
// ---------------------------------------------------------------------------

function verifySignature(rawBody, headers, cfg) {
  if (headers.get('x-staffbase-webhook-signature')) return verifyFormSignature(rawBody, headers, cfg);
  const header = headers.get('webhook-signature');
  if (!header) return { ok: false, reason: 'no signature header found' };
  const name = 'webhook-signature';

  let timestamp;
  const signatures = [];
  for (const part of String(header).split(',')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    const key = part.slice(0, i).trim();
    const value = part.slice(i + 1).trim();
    if (key === 't') timestamp = value;
    else if (key === 'v1') signatures.push(value);
  }

  if (!timestamp || !/^\d+$/.test(timestamp) || signatures.length === 0) {
    return { ok: false, reason: `unrecognised format in ${name} header` };
  }

  const age = Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp));
  if (age > cfg.toleranceSec) return { ok: false, reason: `timestamp outside tolerance (${age}s)` };

  const expected = crypto
    .createHmac('sha256', cfg.signingSecret)
    .update(`${timestamp}.`)
    .update(rawBody)
    .digest();

  const matches = signatures.some((sig) => {
    if (!/^[0-9a-f]+$/i.test(sig)) return false;
    const given = Buffer.from(sig, 'hex');
    return given.length === expected.length && crypto.timingSafeEqual(given, expected);
  });

  return matches ? { ok: true } : { ok: false, reason: `signature mismatch (${name} header)` };
}

// ---------------------------------------------------------------------------
// Form webhook signature (X-Staffbase-Webhook-* headers)
//
// Staffbase Forms signs each delivery with HMAC-SHA256 over
//   v1.<timestamp>.<deliveryId>.<keyId>.<raw body>
// taken from the X-Staffbase-Webhook-Timestamp, -Delivery-Id and -Key-Id
// headers, and sends it as X-Staffbase-Webhook-Signature: v1=<base64url>.
// ---------------------------------------------------------------------------

function decodeSignature(text) {
  const out = [];
  if (/^[0-9a-f]+$/i.test(text) && text.length % 2 === 0) out.push(Buffer.from(text, 'hex'));
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(text)) {
    out.push(Buffer.from(text.replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
  }
  return out.filter((b) => b.length === 32); // SHA-256 output size
}

function secretVariants(secret) {
  const s = secret.trim();
  const out = [{ label: 'raw', key: Buffer.from(s, 'utf8') }];
  const prefixMatch = s.match(/^([A-Za-z]+_)(.+)$/); // e.g. whsec_..., sbwh_...
  const bases = prefixMatch ? [s, prefixMatch[2]] : [s];
  for (const b of bases) {
    if (b !== s) out.push({ label: 'raw without prefix', key: Buffer.from(b, 'utf8') });
    if (/^[0-9a-f]+$/i.test(b) && b.length % 2 === 0 && b.length >= 32) {
      out.push({ label: `hex${b !== s ? ' without prefix' : ''}`, key: Buffer.from(b, 'hex') });
    }
    if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(b) && b.length >= 16) {
      out.push({
        label: `base64${b !== s ? ' without prefix' : ''}`,
        key: Buffer.from(b.replace(/-/g, '+').replace(/_/g, '/'), 'base64'),
      });
    }
  }
  return out;
}

function timestampAgeSec(ts) {
  if (/^\d+$/.test(ts)) {
    const n = Number(ts);
    const sec = n > 1e12 ? n / 1000 : n; // milliseconds or seconds
    return Math.abs(Date.now() / 1000 - sec);
  }
  const parsed = Date.parse(ts);
  return Number.isNaN(parsed) ? null : Math.abs(Date.now() - parsed) / 1000;
}

function verifyFormSignature(rawBody, headers, cfg) {
  const sigHeader = headers.get('x-staffbase-webhook-signature') || '';
  const ts = headers.get('x-staffbase-webhook-timestamp') || '';
  const deliveryId = headers.get('x-staffbase-webhook-delivery-id') || '';
  const keyId = headers.get('x-staffbase-webhook-key-id') || '';

  // Safe to log: signatures and IDs aren't secret.
  const diag = { signatureHeader: sigHeader, timestampHeader: ts, keyId };

  if (ts) {
    const age = timestampAgeSec(ts);
    if (age !== null && age > cfg.toleranceSec) {
      return { ok: false, reason: `timestamp outside tolerance (${Math.round(age)}s)`, diag };
    }
  }

  // The header may hold several entries ("v1=...", "v1,...", "sha256=...") separated by spaces or commas.
  const given = sigHeader
    .split(/[\s,;]+/)
    .map((p) => p.replace(/^(v\d+|sha256|t)[=:]/i, ''))
    .filter((p) => p && !/^(v\d+|sha256)$/i.test(p))
    .flatMap(decodeSignature);

  if (given.length === 0) return { ok: false, reason: 'could not decode signature header', diag };

  if (!ts || !deliveryId || !keyId) return { ok: false, reason: 'missing timestamp, delivery ID or key ID header', diag };
  diag.secretLength = cfg.signingSecret.trim().length; // length only, never the secret

  const prefix = Buffer.from(`v1.${ts}.${deliveryId}.${keyId}.`, 'utf8');
  for (const secret of secretVariants(cfg.signingSecret)) {
    const expected = crypto.createHmac('sha256', secret.key).update(prefix).update(rawBody).digest();
    if (given.some((g) => crypto.timingSafeEqual(g, expected))) {
      return { ok: true, scheme: `forms v1, ${secret.label} secret` };
    }
  }

  return { ok: false, reason: 'form webhook signature did not match. Check STAFFBASE_SIGNING_SECRET', diag };
}

// ---------------------------------------------------------------------------
// Form submission -> news post
// ---------------------------------------------------------------------------

function findAnswerText(event, questionId) {
  const answers = Array.isArray(event.answers) ? event.answers : [];
  const answer = answers.find((a) => a && a.questionId === questionId);
  return answer && typeof answer.value === 'string' ? answer.value.trim() : '';
}

// The form sends plain text. Blank lines become paragraphs, single line breaks become <br>.
function plainTextToHtml(text) {
  if (!text) return '';
  return text
    .replace(/\r\n?/g, '\n')
    .split(/\n\s*\n/)
    .map((para) => para.trim())
    .filter(Boolean)
    .map((para) => `<p>${escapeHtml(para).replace(/\n/g, '<br>')}</p>`)
    .join('\n');
}

function buildPost(event, cfg) {
  const title = findAnswerText(event, cfg.titleQuestionId);
  if (!title) return null;
  const body = findAnswerText(event, cfg.bodyQuestionId);
  return { title, content: plainTextToHtml(body) };
}

// ---------------------------------------------------------------------------
// News API: POST /channels/{channelID}/posts
// ---------------------------------------------------------------------------

async function createNewsPost({ title, content }, externalId, cfg) {
  const body = { contents: { [cfg.locale]: { title, content } } };
  if (externalId) body.externalID = String(externalId);
  if (cfg.publish) body.published = 'true'; // omitted = draft

  const url = `${cfg.apiBaseUrl}/channels/${encodeURIComponent(cfg.channelId)}/posts`;
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${cfg.apiToken}`,
      'Content-Type': 'application/json; charset=UTF-8',
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(20_000),
  });

  const text = await res.text();
  if (!res.ok) {
    const err = new Error(`News API responded ${res.status}: ${text.slice(0, 500)}`);
    err.url = url;
    err.status = res.status;
    throw err;
  }
  return text ? JSON.parse(text) : {};
}

// After a 404, list the channels this API token can see, to help find the right channel ID.
async function listChannels(cfg) {
  try {
    const res = await fetch(`${cfg.apiBaseUrl}/channels?limit=100`, {
      headers: { Authorization: `Basic ${cfg.apiToken}` },
      signal: AbortSignal.timeout(10_000),
    });
    const text = await res.text();
    if (!res.ok) return { status: res.status, body: text.slice(0, 300) };
    const json = JSON.parse(text);
    const items = Array.isArray(json) ? json : json.data || [];
    return items.map((ch) => {
      const loc = ch?.config?.localization || {};
      const firstLocale = Object.values(loc)[0] || {};
      return { id: ch.id, title: firstLocale.title || ch.title || null };
    });
  } catch (e) {
    return { error: e.message };
  }
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

export default async (req) => {
  if (req.method !== 'POST') return reply(405, 'method not allowed');

  const cfg = loadConfig();
  if (cfg.missing.length) {
    log('error', 'missing configuration', { missing: cfg.missing });
    return reply(500, 'server not configured');
  }

  const raw = Buffer.from(await req.arrayBuffer()); // raw bytes, before any JSON parsing

  const check = verifySignature(raw, req.headers, cfg);
  if (!check.ok) {
    // Header names only (no values), to help match Staffbase's signing format.
    log('warn', 'delivery rejected', { reason: check.reason, ...(check.diag || {}), headersReceived: [...req.headers.keys()] });
    return reply(401, 'invalid signature');
  }
  if (check.scheme) log('info', 'signature verified', { scheme: check.scheme });

  let event;
  try {
    event = JSON.parse(raw.toString('utf8'));
  } catch {
    return reply(400, 'invalid JSON');
  }

  const type = event.eventType || event.type || 'unknown';
  const id = event.eventId || event.id || req.headers.get('x-staffbase-webhook-id');
  log('info', 'event received', { id, type, form: event.formTitle, submissionId: event.submissionId });

  if (!cfg.triggerEvents.includes(type)) {
    log('info', 'event type not in TRIGGER_EVENTS, ignored', { type });
    return reply(200, 'ignored');
  }

  const post = buildPost(event, cfg);
  if (!post) {
    log('warn', 'no Title answer in submission, skipped', { id, titleQuestionId: cfg.titleQuestionId });
    return reply(200, 'ignored: no title');
  }

  // Duplicate protection across invocations: claim the event id in Netlify Blobs.
  const store = getStore('staffbase-webhook-events');
  if (id) {
    const { modified } = await store.set(String(id), new Date().toISOString(), { onlyIfNew: true });
    if (!modified) {
      log('info', 'duplicate delivery, skipping', { id });
      return reply(200, 'duplicate');
    }
  }

  try {
    const created = await createNewsPost(post, id, cfg);
    log('info', 'news post created', { eventId: id, postId: created.id, title: post.title, published: cfg.publish });
    return Response.json({ ok: true, postId: created.id ?? null });
  } catch (err) {
    if (id) await store.delete(String(id)).catch(() => {}); // let a retry try again
    const extra = { id, error: err.message, url: err.url, channelIdLength: cfg.channelId.length };
    if (err.status === 404) extra.channelsVisibleToToken = await listChannels(cfg);
    log('error', 'failed to create news post', extra);
    return reply(502, 'news api call failed');
  }
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function reply(status, message) {
  return new Response(message, { status, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
}

function log(level, message, extra = {}) {
  console.log(JSON.stringify({ level, message, ...extra }));
}
