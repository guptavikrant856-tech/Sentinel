# Deploying SentinelAI on Vercel

The frontend is served as static files and the FastAPI backend runs as one Python serverless function (`api/index.py`).
Vercel's filesystem is read-only and instances are short-lived, so two things differ from local use.

## 1. You need a hosted PostgreSQL database
SQLite does not persist on Vercel. Use any free Postgres (Neon, Supabase, Vercel Postgres) and copy its connection string.
Use the SQLAlchemy form: `postgresql+psycopg2://USER:PASSWORD@HOST/DBNAME?sslmode=require`

## 2. Environment variables (Project → Settings → Environment Variables)
| Name | Value |
|---|---|
| `SECRET_KEY` | long random string: `python -c "import secrets; print(secrets.token_urlsafe(48))"` (required; the app refuses to start without it on Vercel) |
| `DATABASE_URL` | the Postgres URL above |
| `COOKIE_SECURE` | `true` |
| `TRUST_PROXY_HEADERS` | `true` (so the real client IP is used for detection) |

Optional: `SMTP_*` for email alerts, as in `backend/.env.example`.

## 3. Deploy
1. Push this folder to a GitHub repository (the `.gitignore` already excludes databases and secrets).
2. In Vercel: Add New → Project → import the repo. Leave the framework as "Other"; `vercel.json` sets the build.
3. Add the variables, then deploy. Tables are created on the first API request.
4. Open the site and register the first account; the first account becomes the administrator.

Or with the CLI: `npm i -g vercel && vercel --prod`.

## What behaves differently on Vercel
- **Model:** there is no disk to keep a trained model, so each new function instance fits a small synthetic-data Isolation Forest in memory on first use (`AUTO_TRAIN`). Scores are demonstration-grade and labelled synthetic. For a persistent model, run on a host with a disk.
- **Rate limiting** is in memory per instance, so it is weaker than on a single server. Put Vercel's firewall/rate limiting in front for real use.
- **Evaluation re-run** is disabled (function time limit). Run `python evaluate.py` locally and redeploy; the stored results are shown on the Evaluation page.
- **Function size:** scikit-learn + numpy + scipy fit within Vercel's limit (about 250 MB unzipped) but are near it. If a deploy fails on size, tell me and I can switch the model to a lighter implementation.
- **Cold starts** add a few seconds to the first request after idle.

I could not test on Vercel itself from here; the backend and frontend are tested locally, and the Vercel config follows Vercel's documented Python + static layout. If the first deploy shows an error, the function log in the Vercel dashboard will say what; send it to me.
