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
  const value = globalThis.Netlify?.env.get(name) ?? process.env[name];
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

const SIGNATURE_HEADERS = ['webhook-signature', 'x-staffbase-webhook-signature'];

function verifySignature(rawBody, headers, cfg) {
  const name = SIGNATURE_HEADERS.find((h) => headers.get(h));
  if (!name) return { ok: false, reason: 'no signature header found' };
  const header = headers.get(name);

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
    log('warn', 'delivery rejected', { reason: check.reason, headersReceived: [...req.headers.keys()] });
    return reply(401, 'invalid signature');
  }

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
    log('error', 'failed to create news post', { id, error: err.message });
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
