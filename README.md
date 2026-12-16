# wasl-worker-host

Runs the Wasl WhatsApp worker on Render. The worker code itself is served by the Wasl project on
Vercel (`/api/worker-bundle`); this repo only holds the host that loads it, relays the gateway's
requests to it, keeps the free instance awake and saves its encrypted state back to Vercel Blob.

Environment (set in Render, never committed): `WASL_RELAY_TOKEN`, `WASL_BACKUP_KEY`,
`WASL_BUNDLE_URL`, `WASL_STATE_URL`, `WASL_OWNER_SETUP_CODE`.
