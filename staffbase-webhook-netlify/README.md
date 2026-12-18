# Staffbase webhook → News API (Netlify)

A Netlify Function that receives Staffbase outbound webhooks, checks the signature, and creates a news post through the Staffbase News API.

Once deployed, the endpoint is:

```
https://<your-site>.netlify.app/webhooks/staffbase
```

## Files

| File | What it does |
|---|---|
| `netlify/functions/staffbase-webhook.mjs` | The function. `buildPost()` is the part you customise |
| `netlify.toml` | Tells Netlify where the function lives and to publish only `public/` |
| `package.json` | One dependency: `@netlify/blobs`, used to skip duplicate deliveries |
| `public/index.html` | Placeholder page (Netlify needs something to publish) |
| `send-test-event.js` | Sends a signed fake event so you can test without Staffbase |

## How it differs from the plain Node server version

- **It finishes the work before replying.** Serverless functions can be frozen once they respond, so it creates the post first and then replies: `200` on success, `502` if the News API fails. Staffbase's delivery history then shows whether the post was really created.
- **Duplicates are tracked in Netlify Blobs**, not in memory, so they're caught across separate invocations. If the News API call fails, the event ID is released so a retry can try again.

## Deploy

### 1. Put the folder in a Git repo and connect it to Netlify
Push this folder to GitHub, GitLab or Bitbucket. In Netlify, choose **Add new project > Import an existing project** and pick the repo. `netlify.toml` already contains the build settings, so leave the build command empty.

Or use the CLI instead:

```bash
npm install
npx netlify login
npx netlify deploy --prod     # asks you to create or link a site the first time
```

### 2. Add environment variables in Netlify
Open your site's **Environment variables** settings and add the variables below. Make sure Functions is included in their scope. Redeploy after adding or changing them.

| Variable | Value |
|---|---|
| `STAFFBASE_SIGNING_SECRET` | From the Staffbase webhook (step 3). Mark as secret |
| `STAFFBASE_API_TOKEN` | Studio API token with editorial access or higher. Mark as secret |
| `STAFFBASE_API_BASE_URL` | Base URL shown on the API token page, e.g. `https://app.staffbase.com/api` |
| `STAFFBASE_CHANNEL_ID` | ID of the news channel to post to |
| `TRIGGER_EVENTS` | Comma-separated event types that should create a post. Leave empty at first to only log events |
| `PUBLISH_POSTS` | `false` for drafts (default), `true` to publish right away |
| `POST_LOCALE` | Optional, default `en_US` |

### 3. Create the webhook in Staffbase Studio
**Settings > Extensions > Webhooks > Create Webhook**
- **Target URL:** `https://<your-site>.netlify.app/webhooks/staffbase`
- **Webhook Events:** the event(s) you want
- **Signing Secret:** generate one, then paste it into `STAFFBASE_SIGNING_SECRET` in Netlify and redeploy

### 4. Test

```bash
STAFFBASE_SIGNING_SECRET='...' node send-test-event.js https://<your-site>.netlify.app/webhooks/staffbase your.event.v1
```

Use the same event type you put in `TRIGGER_EVENTS`. It should return `200 {"ok":true,...}` and create a draft post. Adding `--bad-signature` should return `401`.

To see what happened, look at the function logs in Netlify (**Logs > Functions > staffbase-webhook**) and at **All deliveries** on the Staffbase webhook page.

## Run locally

```bash
npm install
# create a .env file with the variables above (don't commit it)
npx netlify functions:serve --port 9999
node send-test-event.js http://localhost:9999/webhooks/staffbase your.event.v1
```

## About form submissions

The public Staffbase docs (as of December 2026) don't list a form submission event for outbound webhooks. Check the event list in Studio, because what's available depends on your org's products. If there is a form event:

1. Deploy with `TRIGGER_EVENTS` empty and submit a form. The function logs the full payload.
2. Set `TRIGGER_EVENTS` to the event name.
3. Change `buildPost()` to fetch the submission using the ID in `event.data`, because webhook payloads only carry IDs.

## Notes

- **Limits:** Netlify's synchronous function limit (60 seconds) and request size limit (6 MB) are far more than a single News API call needs.
- **Payload field names:** the code reads the event type from `type` (falling back to `eventType` or `event`) and the ID from `id`. Compare these with a real delivery and adjust if needed.
- **Post ID:** the event ID is also sent as the post's `externalID`.
