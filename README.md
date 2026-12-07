# ShadowTrace — AI Endpoint Exposure Monitor

**Project by Dhruv Sompura**

Finds, measures and helps reduce the security risk created by AI tools on employee laptops: unapproved AI apps, secrets pasted into prompts, exposed local model servers, over-privileged AI plug-ins (MCP servers), AI coding agents touching credentials, and missing endpoint protections.

**Live:** `https://shadowtrace.<your-subdomain>.workers.dev`

## Architecture

```
Python agent  --HTTPS + ingest key-->  Cloudflare Worker (/api/*)  -->  D1 database (SQLite)
(agent/)                               auth, validation, rate limit         |
                                                                            v
                                     Dashboard (public/)  <--  GET /api/fleet (cached snapshot)
                                     rules, risk scoring, charts, prompt scanner
```

| Path | What it is |
|---|---|
| `agent/shadowtrace_agent.py` | Read-only endpoint scanner. Python standard library only. |
| `src/worker.js` | API: ingest, fleet snapshot, triage, delete. |
| `schema.sql` | D1 tables. |
| `public/engine.js` | Policy, 10 detection rules, risk model, prompt DLP scanner. |
| `public/app.js`, `help.js`, `app.css`, `index.html` | Dashboard UI and the plain-English explanations. |
| `public/_headers` | Security headers (CSP, no framing, no sniffing). |

## What is real and what is simulated

| Part | Status |
|---|---|
| Agent, API, database, detection rules, risk scoring, prompt scanner, triage | Real code |
| LIVE endpoints in the dashboard | Real machines that uploaded a scan |
| The 36 DEMO laptops, their network and DLP events | **Synthetic**, generated from a fixed seed |
| Control effectiveness in the what-if panel | **Assumptions**, not measurements |

## API

| Method | Path | Key | Purpose |
|---|---|---|---|
| GET | `/api/health` | none | Liveness |
| GET | `/api/fleet` | none | Hosts, events (14 days), triage status |
| POST | `/api/scans` | ingest | Agent uploads a scan |
| POST | `/api/triage` | admin | Set a detection's status |
| DELETE | `/api/hosts/<name>` | admin | Remove an endpoint and its data |

Security design (auth, rate limits, input limits, parameterised SQL, CSP, data minimisation) is explained in the dashboard's **How it works** tab.

## Run locally

```bash
npm install
cp .dev.vars.example .dev.vars
npm run db:init:local
npm run dev                      # http://localhost:8787
SHADOWTRACE_KEY=dev-ingest-key-change-me python3 agent/shadowtrace_agent.py --upload http://localhost:8787
```

## Deploy (free Cloudflare plan)

```bash
npm install
npx wrangler login
npx wrangler d1 create shadowtrace        # copy database_id into wrangler.toml
npm run db:init
npx wrangler deploy
npx wrangler secret put INGEST_KEY        # paste output of: openssl rand -hex 32
npx wrangler secret put ADMIN_KEY         # a different one
export SHADOWTRACE_KEY=<ingest key>
python3 agent/shadowtrace_agent.py --upload https://shadowtrace.<your-subdomain>.workers.dev
```

## Known limitations

- Rules run in the browser; at fleet scale they would run server-side or in a stream processor.
- The agent is a point-in-time snapshot and cannot see process chains, network traffic or prompts, so ST-007 and the network/DLP views use synthetic data.
- Pattern-based DLP has false positives and misses.
- Process-name matching is evadable by renaming a binary.
- One shared ingest key; production would issue a revocable key per device.
- `/api/fleet` is public by design for the demo, which is why the agent sends a hashed hostname and no username.
