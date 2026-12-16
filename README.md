# wasl-worker-host

Runs the Wasl WhatsApp worker on Render. The worker code itself is served by the Wasl project on
Vercel (`/api/worker-bundle`); this repo only holds the host that loads it, relays the gateway's
requests to it, keeps the free instance awake and saves its encrypted state back to Vercel Blob.

It holds no secrets. Every call to it must carry the Wasl project's Vercel OIDC token, which it
checks against Vercel's published keys. On start it asks the project to sync (`/api/wa?__worker=sync`);
the project then sends the worker code and the last saved state, and later saves the state back to
its private Blob store about once an hour.

Settings (Render environment): `WASL_VERCEL_TEAM_SLUG`, `WASL_VERCEL_TEAM_ID`,
`WASL_VERCEL_PROJECT_ID`, `WASL_SYNC_URL`, and optionally `WASL_OWNER_SETUP_SHA`.
