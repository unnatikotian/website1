# Age ZKP — Full Stack

A zero-knowledge proof system that proves a dataset record's age is at
least some threshold (e.g. 18), without ever exposing the underlying
date of birth — not to the frontend, not over the network, not even to
anyone reading the audit log.

## Architecture

```
backend/          FastAPI + SQLite
  age_zkp.py       the cryptographic core (Pedersen commitments, Fiat-Shamir
                    OR-proofs) — same logic used earlier as a standalone demo
  main.py          API: issues proofs from the dataset, verifies proofs,
                    logs both to SQLite for audit
  dataset.csv      the source dataset (loaded into SQLite on first run)
  app.db           created automatically on first run (SQLite database)

frontend/
  index.html       static single-page app; calls the backend's API only,
                    never runs any cryptography itself, never sees a DOB
```

**Where the secret lives:** the DOB never leaves `backend/`. The frontend
only ever receives a proof blob (which is cryptographically proven to
reveal nothing about the DOB) or a plain `true`/`false` verification result.

## Running it

### 1. Backend

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

On first run this creates `app.db` and loads `dataset.csv` into it.
Verify it's up:

```bash
curl http://localhost:8000/api/health
```

### 2. Frontend

Just open `frontend/index.html` directly in a browser (double-click it,
or `open frontend/index.html` / drag into a browser tab). No build step,
no server needed for the frontend itself.

If your backend isn't on `http://localhost:8000`, change the "API"
field at the top of the page to point at wherever it's running.

## Deploying so both are reachable by a link

**Netlify alone can't do this** — Netlify only serves static files. It has
no way to keep a Python process running, and even its serverless
Functions product doesn't run Python and can't reliably persist a
SQLite file between invocations. So the deploy needs two different
services:

### Step 1 — Backend on Render (free tier)

1. Push this whole folder to a GitHub repo.
2. Go to https://dashboard.render.com → **New** → **Blueprint** → point it
   at your repo. Render will read `render.yaml` (already included here)
   and configure the service automatically. Or do it by hand: **New** →
   **Web Service** → your repo → set **Root Directory** to `backend`,
   **Build Command** to `pip install -r requirements.txt`, **Start
   Command** to `uvicorn main:app --host 0.0.0.0 --port $PORT`, plan
   **Free**.
3. Deploy. You'll get a URL like `https://age-zkp-backend.onrender.com`.
4. Confirm it's alive: `curl https://age-zkp-backend.onrender.com/api/health`

**Two free-tier quirks to know about, straight from Render's docs:**
- **Cold start**: a free service sleeps after 15 minutes with no traffic,
  and takes ~30–60 seconds to wake up on the next request. The frontend's
  status dot will show red until it's warmed up — that's expected, not a bug.
- **Ephemeral filesystem**: free services lose local file changes (including
  `app.db`) whenever they redeploy, restart, or spin down after sleeping.
  Practically: the dataset always reloads fine (it comes from `dataset.csv`,
  which is part of the repo), but the **audit log will periodically reset**.
  Fine for a demo; for a persistent audit trail, upgrade to a paid instance
  with a persistent disk, or swap SQLite for Render's managed Postgres.

### Step 2 — Frontend on Netlify

1. Before deploying, open `frontend/index.html` and set the default value
   of the `#apiBase` input to your Render URL from Step 1, so visitors
   don't have to type it in manually:
   ```html
   <input type="text" id="apiBase" value="https://age-zkp-backend.onrender.com">
   ```
2. Go to https://app.netlify.com/drop and drag the `frontend` folder in —
   you'll get a live link immediately (sign up afterward to keep it
   permanently, or connect it to your GitHub repo for auto-deploys on push).

That's it — one link for people to open, which talks to your Render
backend automatically.

### Alternatives if you outgrow Render's free tier

- **Railway**: excellent developer experience, but as of 2026 it no
  longer has a genuinely permanent free tier — a one-time $5 trial
  credit, then $5/month minimum (Hobby plan) to keep a service running.
  Worth it if you want persistent volumes without Render's ephemeral-disk
  limitation.
- **Fly.io**: usage-based, no permanent free tier either, but supports
  persistent volumes and lets you deploy close to users geographically.
- **A cheap VPS** (e.g. Hetzner, DigitalOcean): more setup work (you
  manage the OS yourself), but a genuinely persistent SQLite file and
  predictable flat pricing (~$4–5/month).

- **CORS**: `main.py` currently allows all origins (`allow_origins=["*"]`)
  so the frontend can be hosted anywhere during a demo. Restrict this to
  your actual frontend's domain before treating this as production.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/records?limit=&offset=` | List dataset records (never includes DOB) |
| POST | `/api/issue` | `{record_id, threshold}` → `{success, proof}` or `{success:false, reason}` |
| POST | `/api/verify` | `{proof}` → `{valid, threshold}` |
| GET | `/api/audit/issuances?limit=` | Recent issuance log |
| GET | `/api/audit/verifications?limit=` | Recent verification log |
| GET | `/api/health` | Liveness check |

## Known limitations (same as the standalone demo, now more visible)

- **Refusal leaks the answer.** If a record fails the threshold, the
  server can't produce *any* valid proof — the refusal itself reveals
  the record is under the threshold. Fine for a demo; a production
  system would want the issuer to always return an (possibly-invalid)
  proof-shaped response to avoid this side channel.
- **No credential authenticity binding.** This proves an internal fact
  about the dataset's `DOB` column, not that the DOB came from a
  government-signed credential (see the Anon Aadhaar discussion — a
  meaningfully harder, different project).
- **SQLite is single-file and not concurrent-write-safe at scale.** Fine
  for a demo; swap for Postgres before any real traffic.
