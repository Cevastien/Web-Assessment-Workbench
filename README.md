# Pentest Workbench

An AI-assisted website security assessment workspace built with **Next.js, React, TypeScript, FastAPI, PostgreSQL, OWASP ZAP and Nmap**. Results stay grouped by assessment. Human assessors review evidence, record decisions, read attributed AI guidance and export printable PDF/HTML reports.

**Project target:** [Contnental Fitness Gym](https://contnental-gym.vercel.app/). Assess only the applications and methods for which you have permission. Application ownership does not authorize testing a hosting provider's shared infrastructure.

## Contents

- [Requirements](#requirements)
- [First-time setup](#first-time-setup-windows-powershell)
- [Local demo login](#local-demo-login)
- [Get a Groq API key](#get-a-groq-api-key)
- [Environment variables](#environment-variables)
- [Run an assessment](#run-an-assessment)
- [Everyday commands](#everyday-commands)
- [Change the administrator](#change-the-administrator)
- [Monitoring](#monitoring)
- [Troubleshooting](#troubleshooting)
- [Development and tests](#development-and-tests)
- [Architecture and limits](#architecture-and-limits)

## Requirements

1. Install [Git](https://git-scm.com/downloads).
2. Install and start [Docker Desktop](https://www.docker.com/products/docker-desktop/). On Windows, use Linux containers and the WSL 2 setup in the [official installation instructions](https://docs.docker.com/desktop/setup/install/windows-install/).
3. Internet access for image/package downloads, the authorized target and optional Groq requests.
4. Your own **Groq API key** for AI reports/confidence estimates. Without it, scanning and human review remain available and AI shows an unavailable status.

Docker includes Node.js, Python, PostgreSQL, Nmap and ZAP. You do **not** need to install those separately, create a Supabase account or configure GitHub OAuth. Supabase belongs to the separately hosted Gym target; the Workbench uses PostgreSQL.

Check Docker in PowerShell:

```powershell
git --version
docker --version
docker compose version
docker info
```

If `docker info` cannot connect, open Docker Desktop and wait for its engine to start.

## First-time setup (Windows PowerShell)

Run each step in **PowerShell**, starting in a folder where you keep school projects.

### 1. Clone the repository

```powershell
git clone https://github.com/Cevastien/Web-Assessment-Workbench.git
cd Web-Assessment-Workbench
```

All following commands run from this repository root, beside `docker-compose.yml`.

### 2. Generate `.env` and the administrator

This uses the official Python Docker image; host Python is optional:

```powershell
docker run --rm -v "${PWD}:/workspace" -w /workspace python:3.12-slim python scripts/setup_local.py --demo
```

The script creates `.env` from [.env.example](.env.example), sets up the demo administrator, and generates **new database, session, scanner and monitoring secrets for your installation**. It stores a salted password hash rather than the plaintext password. Existing `.env` files are left untouched.

If Python 3.12 is installed, the equivalent command is:

```powershell
python scripts/setup_local.py --demo
```

To choose your own credentials on the **first setup**, omit `--demo`:

```powershell
docker run --rm -it -v "${PWD}:/workspace" -w /workspace python:3.12-slim python scripts/setup_local.py
```

Passwords are hidden while typing and require at least 12 characters. For an existing installation, use [Change the administrator](#change-the-administrator) instead of regenerating its secrets.

### 3. Add your own Groq key

```powershell
notepad .env
```

Paste your key after `GROQ_API_KEY=`. Leave generated secrets and the database URL intact, save, then close Notepad. See [Get a Groq API key](#get-a-groq-api-key). Leave it empty to run without AI.

### 4. Build and start

```powershell
docker compose config --quiet
docker compose up -d --build
docker compose ps
```

The first build downloads dependencies and can take several minutes. Normal startup runs four services: **frontend, backend, database and zap**. PostgreSQL uses a persistent Docker volume. ZAP can take longer than the web page to become ready.

### 5. Open the application

| Service | Address |
| --- | --- |
| Workbench | [http://localhost:3000](http://localhost:3000) |
| Backend health | [http://localhost:8011/health](http://localhost:8011/health) |
| API documentation | [http://localhost:8011/docs](http://localhost:8011/docs) |
| PostgreSQL / ZAP | Internal Docker network; no published host port |

Protected API operations still require an administrator session. The frontend proxies requests through `/backend`, using `http://backend:8000` **inside Docker**. Do not enter the container hostname in your browser.

## Local demo login

Use these credentials when you ran setup with `--demo`:

```text
Username: admin
Password: n6HnbPxYtRFkx3hjohPBrr1XeRM
```

This is a **public classroom demo account**, deliberately documented for local use. Choose a different password before sharing or hosting an installation. Default host ports bind to `127.0.0.1`; this guide does not expose the app publicly. A trailing backslash is not part of either credential.

A fresh clone has its own empty assessment history. Private `.env` files, API keys, database dumps, old findings and sessions are not included. The configured Contnental target is created automatically; review its scope in Settings before scanning.

## Get a Groq API key

The current scan report/confidence workflow uses **Groq**. You do not need an OpenAI API key for `openai/gpt-oss-120b`: the model is accessed through Groq.

1. Sign in or create an account at [Groq Console](https://console.groq.com/).
2. Open [API Keys](https://console.groq.com/keys), choose **Create API Key**, and copy your key. Your project role must allow key creation.
3. Set these entries in your private `.env`:

   ```dotenv
   AI_PROVIDER=groq
   GROQ_API_KEY=paste-your-own-groq-key-here
   GROQ_MODEL=openai/gpt-oss-120b
   ```

4. If already running, recreate the backend to load the changed environment:

   ```powershell
   docker compose up -d --force-recreate backend
   ```

5. Open **Settings → AI provider → Check server connection** in the app. This validates provider access; inference also depends on model availability, request size and account limits.

The key stays on the backend. Do not create `NEXT_PUBLIC_GROQ_API_KEY`, commit `.env`, or paste your real key into screenshots, a README or an issue. See the [Groq quickstart](https://console.groq.com/docs/quickstart) and [rate limits](https://console.groq.com/docs/rate-limits).

**Other APIs:** Setup generates the internal ZAP key, PostgreSQL password and monitoring-signing key locally. There is no separate Nmap API key/account. GitHub client IDs/secrets and the target's Supabase credentials are not required in local administrator mode.

## Environment variables

You do **not** execute `.env` as a terminal command. Docker Compose reads it and passes settings to the services. `.env.example` is a reference template with empty secret/hash fields: use setup to create a complete local file instead of copying empty values.

| Variable | Purpose / local value |
| --- | --- |
| `AUTH_MODE` | `local` administrator login |
| `LOCAL_ADMIN_USERNAME` | `admin` for demo setup, otherwise your chosen name |
| `LOCAL_ADMIN_PASSWORD_HASH` | Generated salted scrypt hash; never a plaintext password |
| `AUTH_SESSION_SECRET` | Generated session-signing secret |
| `AUTH_COOKIE_SECURE` | `false` for local HTTP, not a public HTTPS deployment setting |
| `WORKBENCH_WEB_PORT` | Host browser port, default `3000` |
| `WORKBENCH_API_PORT` | Host API port, default `8011`; container port remains `8000` |
| `NEXT_PUBLIC_API_BASE` | `/backend`, using the frontend proxy |
| `ASSESSMENT_DB_PASSWORD` | Generated PostgreSQL password |
| `DATABASE_URL` | Generated matching connection string, using Docker hostname `database` |
| `AI_PROVIDER` | `groq` for the current AI report/confidence workflow |
| `GROQ_API_KEY` | Your own Groq key; empty means AI unavailable |
| `GROQ_MODEL` | `openai/gpt-oss-120b`, subject to provider availability |
| `ZAP_BASE_URL` | `http://zap:8080` inside Docker |
| `ZAP_API_KEY` | Generated internal scanner credential |
| `MONITOR_INGEST_KEY` | Generated signing key shared by local frontend/backend |
| `MONITOR_WEBSITE_URL` | `https://contnental-gym.vercel.app` for optional Gym events |
| `ENABLE_ACTIVE_SCANS` | `false`; enable only for expressly authorized SQL testing |
| `ALLOW_CUSTOM_TARGETS` | `false` binds registration to the configured target |
| `ENABLE_TRAINING_LAB` | `false`; optional isolated Juice Shop support |

After changing backend settings, run `docker compose up -d --force-recreate backend`. For session/monitoring values used by both services:

```powershell
docker compose up -d --force-recreate frontend backend
```

Do not change the database password/URL after PostgreSQL initializes unless you also deliberately change the database user's password. Recreating a container does not reset the persistent database.

### macOS / Linux

Use `"$(pwd):/workspace"` for the mount and your preferred editor:

```bash
git clone https://github.com/Cevastien/Web-Assessment-Workbench.git
cd Web-Assessment-Workbench
docker run --rm -v "$(pwd):/workspace" -w /workspace python:3.12-slim python scripts/setup_local.py --demo
nano .env
docker compose config --quiet
docker compose up -d --build
```

## Run an assessment

1. Sign in. Open **Settings → Website** and review the saved target, permitted paths and exclusions.
2. Choose **New assessment**, enter `https://contnental-gym.vercel.app/`, and select **Quick**, **Standard** or **Custom**.
3. Confirm permission and start. Quick uses crawling and passive ZAP checks; Standard selects all four tools; Custom allows individual checks. Optional depth, child-page and excluded-path controls bound crawling.
4. Watch the saved tool states. Failed or skipped does not mean clean.
5. After scanning, AI automatically prepares a consolidated report and confidence estimates if Groq is available. These stay attached to the assessment.
6. Use **Findings → Review** to inspect evidence, write notes, and choose **Confirm** or **False positive**. AI does not make the decision.
7. Open the saved assessment to **Export PDF**, or choose **More actions → Export HTML**. Reports include the logo, scope, counts, guidance, observation register and blank signature fields.

Active SQL checks require `ENABLE_ACTIVE_SCANS=true`, a backend recreation and explicit permission. They use only ZAP rule `40018` against eligible GET parameters, with bounded runtime and low attack strength. This is not SQLmap or an automated password attack. Leave Nmap unselected for Vercel's shared network infrastructure unless separately permitted.

You do not need to rescan a remote target merely to check installation: sign-in, health, Settings and empty history can be verified first. The pipeline shows crawler, Nmap, passive ZAP, optional SQL checks and automatic AI analysis with separate selected/skipped states.

## Everyday commands

Use the same repository directory and `.env` each time:

```powershell
# Start, keeping saved assessments
docker compose up -d

# Show status
docker compose ps

# Inspect recent logs
docker compose logs --tail=80 frontend backend zap

# Follow activity; Ctrl+C stops watching, not the containers
docker compose logs -f backend zap

# Stop, preserving containers and database data
docker compose stop

# Remove containers/network, preserving the database volume
docker compose down

# Update and rebuild
git pull --ff-only
docker compose up -d --build

# Check health in PowerShell
curl.exe http://localhost:8011/health
```

`docker compose down` preserves volumes. Do not add `-v`/`--volumes` unless you intend to delete that installation's saved assessments and monitoring data. Normal updates do not need a database reset.

### Port conflicts

If ports are occupied, edit `.env`, for example:

```dotenv
WORKBENCH_WEB_PORT=3010
WORKBENCH_API_PORT=8012
```

Run `docker compose up -d`. Open `http://localhost:3010`; health becomes `http://localhost:8012/health`. Container addresses remain `backend:8000`, `database:5432` and `zap:8080`. Compose sets allowed browser origins for the selected web port; `/backend` continues working.

## Change the administrator

This tool prompts for a username and hidden password, writes a new hash into your mounted `.env`, and saves a private backup of the old file:

```powershell
docker compose run --rm -it --no-deps -v "${PWD}:/workspace" backend python create_local_admin.py --env-file /workspace/.env
docker compose up -d --force-recreate frontend backend
```

Changing the hash invalidates existing sessions. For a custom environment filename, replace `/workspace/.env` and use the matching `docker compose --env-file ...` thereafter. `.env.before-admin-*` backups are ignored by Git.

## Monitoring

**Alerts** reviews detections. **Alert analytics** shows traffic/login trends, review outcomes and searchable, paginated event history. Local navigation and authentication events are recorded when the generated monitoring key is configured. Rules flag failed-login bursts, rapid requests, repeated access denials and sensitive-path probes. An address may represent a shared proxy; detections do not prove an attack succeeded.

The Gym source remains **waiting** until authentic target logs are connected. Scanning cannot reveal visitors. See [monitoring setup](monitoring/README.md) for signed server events and JSONL imports.

For a genuine, approved JSONL export on your computer:

```powershell
python scripts/forward_access_logs.py --file C:\path\gym-access.jsonl --env-file .env --receiver http://localhost:8011/monitoring/ingest
```

This optional command requires host Python, unlike Docker-only app setup. Replace the path with your actual export; use `--follow` only for an actively written file. Exclude passwords, cookies, authentication headers and request bodies. A remote Vercel/Render service cannot reach your computer by calling its own `localhost`; use an approved connection or a local export.

## Troubleshooting

| Problem | Check / resolution |
| --- | --- |
| Docker cannot connect | Start Docker Desktop, use Linux containers and wait for `docker info`. Follow the WSL 2 instructions if needed. |
| `.env` exists | Setup preserves it. Edit it or reset the admin; do not regenerate database secrets over an existing installation. |
| Admin not configured / login fails | Generate `.env` through setup and recreate the backend. Demo credentials apply only to `--demo`. The hash field must remain a hash. |
| Sign-in service cannot be reached | Check `docker compose ps`, backend logs and your selected API port. |
| Database password authentication failed | Use the `.env` that initialized the volume. Editing a variable does not change a password already stored in PostgreSQL. |
| Scanner starting / progress reconnects | Allow ZAP to warm up; check health and backend/ZAP logs. After a restart, stop any interrupted run in the app before starting another. |
| AI unavailable | Set your own Groq key and `AI_PROVIDER=groq`, recreate the backend, and check Settings. |
| AI HTTP 429 / retry fails | Check provider/account/model limits and let the retry finish. Scanner results and human decisions remain saved. |
| SQL checks unavailable | Confirm permission, enable active scans, recreate the backend and verify ZAP rule 40018 is available. |
| Repository context unverified | Local admin mode needs no GitHub sign-in. Scanning a URL does not grant source-code access; use recorded response evidence. |
| Gym monitoring empty | Connect real logs. Workbench and remote Gym traffic are separate sources. |
| Port occupied | Change `WORKBENCH_WEB_PORT` / `WORKBENCH_API_PORT` as above. |
| No old findings | A fresh installation has its own database. JSON uploads are disabled; use authorized live assessments. |

`docker compose config --quiet` validates without displaying settings. Plain `docker compose config` prints resolved secrets; do not post that output or `.env` in screenshots/issues.

## Development and tests

### Backend tests through Docker

Tests use isolated in-memory SQLite, not the saved PostgreSQL workspace. Mounting the repository supplies both tests and setup scripts:

```powershell
docker compose run --rm --no-deps -e DATABASE_URL=sqlite:// -v "${PWD}:/workspace" -w /workspace/backend backend python -m unittest discover -s tests
```

### Frontend checks in the running container

```powershell
docker compose exec frontend npx tsc --noEmit
docker compose exec frontend sh -c 'node --experimental-strip-types --test tests/*.test.mjs'
```

### Optional frontend development on your computer

Install Node.js 22 first. Keep Docker's backend/database/scanner and stop its frontend to free port 3000:

```powershell
docker compose stop frontend
docker compose up -d backend database zap
cd frontend
npm ci
$env:ASSESSMENT_API_ORIGIN="http://127.0.0.1:8011"
npm run dev
```

Substitute your API port if different. Sign in with the same administrator. Navigation telemetry is configured in the standard Docker frontend; a separate host dev process needs the same server-only monitoring settings to emit it. Never place secrets in `NEXT_PUBLIC_*`. To return to Docker, stop `npm run dev`, return to the root, and run `docker compose up -d frontend`.

## Architecture and limits

| Component | Role |
| --- | --- |
| Next.js frontend | UI, same-origin `/backend` proxy, navigation telemetry |
| FastAPI backend | Authentication, scope, scanners, AI, reviews and exports |
| PostgreSQL | Assessments, findings, decisions and monitoring records |
| ZAP | HTML-link spider, passive checks, optional SQL-only policy |
| Nmap in backend image | Restricted TCP connect checks on an authorized host's web ports |
| Groq | Consolidated guidance and attributed evidence-support estimates |

AI guidance and code are suggestions, not observed source evidence or automatically applied fixes. Original severity is retained when an assessor adjusts it. A verified fix requires a recorded passed human retest. Confidence is a subjective evidence-support estimate, not a calibrated exploit probability; matching profiles may share a disclosed estimate. Unavailable results receive no invented score.

The crawler does not provide complete authenticated or JavaScript-only coverage. Suggested [OWASP Top 10:2025](https://top10.owasp.org/2025/) mappings do not prove complete testing. A hosted frontend cannot run local scanner binaries. This guide describes the **local Docker installation**, not internet deployment.

Normal startup excludes optional profiles: `juice-shop` uses `lab`; legacy `ollama`/`ollama-model` services use `legacy-ai`. The current report/confidence pipeline requires Groq, and the legacy profile does not replace it. Classmates need neither profile for normal setup.
