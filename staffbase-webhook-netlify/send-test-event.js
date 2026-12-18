// send-test-event.js
// Sends a signed fake event to your receiver, the same way Staffbase signs it.
//
//   STAFFBASE_SIGNING_SECRET=... node send-test-event.js [url] [eventType]
//
// Defaults: url = http://localhost:8888/webhooks/staffbase, eventType = test.event.v1
// Add --bad-signature to check that tampered deliveries are rejected.

'use strict';

const crypto = require('node:crypto');

const args = process.argv.slice(2).filter((a) => !a.startsWith('--'));
const badSignature = process.argv.includes('--bad-signature');

const url = args[0] || 'http://localhost:8888/webhooks/staffbase';
const type = args[1] || 'test.event.v1';
const secret = process.env.STAFFBASE_SIGNING_SECRET;

if (!secret) {
  console.error('Set STAFFBASE_SIGNING_SECRET first.');
  process.exit(1);
}

const event = {
  id: crypto.randomUUID(),
  type,
  createdAt: new Date().toISOString(),
  data: {
    formId: 'example-form-id',
    submissionId: 'example-submission-id',
    name: 'Jane Doe',
    message: 'Hello from a test submission <script>alert(1)</script>',
  },
};

const body = JSON.stringify(event);
const t = Math.floor(Date.now() / 1000);
let v1 = crypto.createHmac('sha256', secret).update(`${t}.${body}`).digest('hex');
if (badSignature) v1 = v1.replace(/^./, (c) => (c === '0' ? '1' : '0'));

(async () => {
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Webhook-Signature': `t=${t},v1=${v1}`,
    },
    body,
  });
  console.log(`${res.status} ${await res.text()}  (event id ${event.id}, type ${type})`);
})().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
