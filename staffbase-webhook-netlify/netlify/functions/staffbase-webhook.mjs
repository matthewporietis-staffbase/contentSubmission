// netlify/functions/staffbase-webhook.mjs
// Netlify Function: receives Staffbase outbound webhooks, verifies the
// signature, and creates a news post through the Staffbase News API.
//
// Deployed at:  https://<your-site>.netlify.app/webhooks/staffbase
// Config:       environment variables set in the Netlify UI (see README.md)

import crypto from 'node:crypto';
import { getStore } from '@netlify/blobs';

export const config = {
  path: '/webhooks/staffbase',
};

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

function env(name, fallback) {
  return globalThis.Netlify?.env.get(name) ?? process.env[name] ?? fallback;
}

function loadConfig() {
  const cfg = {
    signingSecret: env('STAFFBASE_SIGNING_SECRET'),
    apiToken: env('STAFFBASE_API_TOKEN'),
    apiBaseUrl: (env('STAFFBASE_API_BASE_URL') || '').replace(/\/+$/, ''),
    channelId: env('STAFFBASE_CHANNEL_ID'),
    triggerEvents: (env('TRIGGER_EVENTS', '') || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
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
// Staffbase sends:  Webhook-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256>
// Signed string:    "<t>.<raw request body>"
// ---------------------------------------------------------------------------

function verifySignature(rawBody, header, cfg) {
  if (!header) return { ok: false, reason: 'missing Webhook-Signature header' };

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
    return { ok: false, reason: 'malformed Webhook-Signature header' };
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

  return matches ? { ok: true } : { ok: false, reason: 'signature mismatch' };
}

// ---------------------------------------------------------------------------
// Turn an event into a news post   <-- customise this
//
// Webhook payloads carry resource IDs in `data`, not full content. For a real
// form flow you'll likely fetch the submission with that ID first.
// ---------------------------------------------------------------------------

function buildPost(event) {
  const data = event.data || {};
  const rows = Object.entries(data)
    .map(([key, value]) => {
      const text = typeof value === 'string' ? value : JSON.stringify(value);
      return `<li><strong>${escapeHtml(key)}:</strong> ${escapeHtml(text)}</li>`;
    })
    .join('');

  return {
    title: `New submission (${eventType(event)})`,
    teaser: 'Created automatically from a Staffbase webhook.',
    content: `<p>A new submission came in.</p><ul>${rows}</ul>`,
  };
}

// ---------------------------------------------------------------------------
// News API: POST /channels/{channelID}/posts
// ---------------------------------------------------------------------------

async function createNewsPost({ title, teaser, content }, externalId, cfg) {
  const body = { contents: { [cfg.locale]: { title, teaser, content } } };
  if (externalId) body.externalID = String(externalId);
  if (cfg.publish) body.published = 'true'; // omitted = draft

  const res = await fetch(`${cfg.apiBaseUrl}/channels/${encodeURIComponent(cfg.channelId)}/posts`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${cfg.apiToken}`,
      'Content-Type': 'application/json; charset=UTF-8',
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(20_000),
  });

  const text = await res.text();
  if (!res.ok) throw new Error(`News API responded ${res.status}: ${text.slice(0, 500)}`);
  return text ? JSON.parse(text) : {};
}

// ---------------------------------------------------------------------------
// Handler
//
// Unlike the long-running server version, this does the work before replying.
// Serverless functions can be frozen once they respond, and the News API call
// fits easily in Netlify's time limit. It also means Staffbase's delivery
// history shows whether the post was actually created.
// ---------------------------------------------------------------------------

export default async (req) => {
  if (req.method !== 'POST') return reply(405, 'method not allowed');

  const cfg = loadConfig();
  if (cfg.missing.length) {
    log('error', 'missing configuration', { missing: cfg.missing });
    return reply(500, 'server not configured');
  }

  const raw = Buffer.from(await req.arrayBuffer()); // raw bytes, before any JSON parsing

  const check = verifySignature(raw, req.headers.get('webhook-signature'), cfg);
  if (!check.ok) {
    log('warn', 'delivery rejected', { reason: check.reason });
    return reply(401, 'invalid signature');
  }

  let event;
  try {
    event = JSON.parse(raw.toString('utf8'));
  } catch {
    return reply(400, 'invalid JSON');
  }

  const type = eventType(event);
  const id = event.id;
  log('info', 'event received', { id, type });

  if (!cfg.triggerEvents.includes(type)) {
    log('info', 'event type not in TRIGGER_EVENTS, logged only', { type, payload: event });
    return reply(200, 'ignored');
  }

  // Duplicate protection across invocations: claim the event id in Netlify Blobs.
  // onlyIfNew makes the write fail if another delivery already claimed it.
  const store = getStore('staffbase-webhook-events');
  if (id) {
    const { modified } = await store.set(String(id), new Date().toISOString(), { onlyIfNew: true });
    if (!modified) {
      log('info', 'duplicate delivery, skipping', { id });
      return reply(200, 'duplicate');
    }
  }

  try {
    const created = await createNewsPost(buildPost(event), id, cfg);
    log('info', 'news post created', { eventId: id, postId: created.id, published: cfg.publish });
    return Response.json({ ok: true, postId: created.id ?? null });
  } catch (err) {
    // Release the claim so a retry of this delivery can try again.
    if (id) await store.delete(String(id)).catch(() => {});
    log('error', 'failed to create news post', { id, error: err.message });
    return reply(502, 'news api call failed');
  }
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function eventType(event) {
  return event.type || event.eventType || event.event || 'unknown';
}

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
