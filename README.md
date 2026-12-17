# Pentest Workbench

AI-assisted website assessment with Next.js, FastAPI, PostgreSQL, OWASP ZAP and Nmap. Findings, human review decisions, AI guidance and printable reports stay grouped by assessment.

**Target:** [Contnental Fitness Gym](https://contnental-gym.vercel.app/). Run only the checks covered by the target owner's permission.

## Easy local setup (Windows PowerShell)

Install [Git](https://git-scm.com/downloads) and [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/), then open Docker Desktop and wait for it to start. Docker installs the other required software for you.

### 1. Download the project

```powershell
git clone https://github.com/Cevastien/Web-Assessment-Workbench.git
cd Web-Assessment-Workbench
```

### 2. Generate all local keys and `.env`

Copy this **one command**. You do not need Python installed on your computer:

```powershell
docker run --rm -v "${PWD}:/workspace" -w /workspace python:3.12-slim python scripts/setup_local.py --demo
```

It creates `.env`, configures the demo login, and generates the ZAP API key, monitoring key, session secret and matching database credentials. **Do not generate or copy these keys separately.** If `.env` already exists, the script preserves it; continue using that file.

### 3. Add your Groq key for AI

Create your own key at [Groq API Keys](https://console.groq.com/keys), then open:

```powershell
notepad .env
```

Paste the key after `GROQ_API_KEY=`, save and close Notepad. Leave the other generated entries alone. Groq is the **only key you obtain from an external account** for the normal local setup. You can leave it blank to use scanning and human review without AI.

### 4. Start the app

```powershell
docker compose up -d --build --wait --wait-timeout 240
docker compose ps
```

Open **[http://localhost:3000](http://localhost:3000)**. The first build can take several minutes. The command waits for ZAP, the API and the page to be healthy before returning. If it times out, check Docker Desktop and `docker compose logs --tail=60 backend zap`, then rerun the same command. You do not need to start ZAP manually.

```text
Username: admin
Password: n6HnbPxYtRFkx3hjohPBrr1XeRM
```

These are public classroom demo credentials set by `--demo`. A fresh installation has empty assessment history. Keep the generated `.env` private; choose your own administrator password before hosting or sharing an installation. The standard ports bind only to `127.0.0.1`.

## Which APIs and keys does the system use?

| Service / API | What it does | What classmates must do |
| --- | --- | --- |
| **Groq API** | Generates consolidated AI guidance and finding-confidence estimates. Backend calls `api.groq.com`. | Create your own `GROQ_API_KEY` and paste it in `.env`. The model is `openai/gpt-oss-120b` through Groq; no separate OpenAI key is needed. |
| **OWASP ZAP API** | The backend controls crawling, passive scanning and the optional SQL-only policy through ZAP's JSON API. Docker address: `http://zap:8080`. | Nothing extra: setup generates `ZAP_API_KEY`, and Compose configures the same key in ZAP and the backend. No ZAP account, website registration or manual daemon command is needed. |
| **Workbench API (FastAPI)** | Handles login, targets, assessments, findings, decisions and exports. Health: `http://localhost:8011/health`; docs: `http://localhost:8011/docs`. | Sign in normally. The frontend uses `/backend`; protected operations use the admin session, not an extra purchased API key. |
| **Monitoring ingestion API** | Accepts signed Workbench/Gym events at `/monitoring/ingest` for alerts and analytics. | Setup generates `MONITOR_INGEST_KEY`. Local Workbench events use it automatically; Gym events require a separate approved log connection. |
| **GitHub API / OAuth (optional)** | Supports repository access and matching source context in the optional GitHub connection flow. | Not required in local administrator mode. Do not create GitHub OAuth credentials just to run the class demonstration. |
| **Supabase APIs (Gym target)** | The separately hosted Gym uses Supabase for authentication/database services. | Not part of Workbench setup. Classmates do not need the Gym's Supabase keys to run this application. |

**Not additional APIs:** Nmap is an installed command-line tool, and PostgreSQL is a database connection. `AUTH_SESSION_SECRET` signs login sessions; it is generated locally and is not an external API key. Setup also creates `ASSESSMENT_DB_PASSWORD` and the matching `DATABASE_URL`.

**About `-join`:** If this is the command you remember, `-join` is a PowerShell operator that combines strings and can appear in random-secret generation commands. It is not an API or another setup requirement. The setup command in step 2 replaces that manual key-generation work.

Never expose ZAP's API port or paste real API keys into the README. `.env.example` contains only placeholders. Docker keeps ZAP and PostgreSQL inside its network.

## After setup

- Open **Settings → AI provider → Check server connection** to check Groq.
- Review **Settings → Website**, then choose **New assessment**. Quick includes the crawler, Nmap web-port scan, and passive ZAP checks. Select only checks covered by your authorization.
- Use **Findings → Review** for evidence and human decisions. Export PDF from that review or a selected assessment; PDF/HTML downloads always generate a fresh snapshot of saved decisions for that run. Confirmations do not transfer between scans of the same website. Previously downloaded files remain snapshots, so export again after changes.
- Gym monitoring remains waiting until real server logs are connected; scanning does not reveal its visitors.

### Account audit log

Open **Audit log** under Workspace to review recorded account actions. Search by account, target, finding or scan ID; filter by action; choose 10, 25 or 50 rows per page; use Refresh to load new events. Details include the event reference and available assessment/finding references.

The history includes recorded sign-ins, scan starts/stops, finding decisions, severity changes, fixes and retests. New sign-outs, target/scope saves and successful PDF/HTML exports are also recorded. Older actions appear only if they were logged at the time. The authenticated page is read-only and does not display credentials or unrestricted raw event payloads. A shared administrator login identifies that account, not the individual classmate using it. This is account activity history, not visitor monitoring or a tamper-proof external logging service.

### Directory discovery (Dir Bruter)

Standard scans include Dir Bruter; select it individually in Custom. It makes at most 40 sequential GET requests across up to three approved scope paths, with a short pause between requests and a 45-second stage limit. It uses a bundled common-path list, so no extra installation, API key or downloaded wordlist is needed. Quick scans leave it off.

Excluded paths remain excluded, redirects are not followed, and two random missing paths per scope path help filter wildcard and soft-404 responses. Discoveries appear in the pipeline, findings, automatic AI analysis and printable reports. Response bodies are not saved. A path returning 200, a redirect, 401 or 403 is an **informational observation**, not proof of a vulnerability; an assessor must verify exposure before raising its severity. A failed or interrupted discovery stage is marked incomplete.

## Everyday commands

Run these from the same project folder:

```powershell
# Start again, preserving your saved data
docker compose up -d

# Apply an edited .env and rebuild after code updates
docker compose up -d --build

# Stop without deleting data
docker compose stop

# Show status or recent scanner/backend logs
docker compose ps
docker compose logs --tail=60 backend zap
```

Do not add `--volumes` / `-v` to `docker compose down` unless you intend to delete that installation's saved database. If you change only `GROQ_API_KEY`, `docker compose up -d --force-recreate backend` loads the new value.

<details>
<summary><strong>More options: API details, .env reference, custom login, troubleshooting and tests</strong></summary>

The sections below are reference material, not extra steps for normal setup.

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
docker compose up -d --build --wait --wait-timeout 240
```

### Prefer your own administrator on first setup?

Omit `--demo` and answer the hidden password prompts:

```powershell
docker run --rm -it -v "${PWD}:/workspace" -w /workspace python:3.12-slim python scripts/setup_local.py
```

If host Python 3.12 is installed, `python scripts/setup_local.py --demo` is an equivalent alternative to step 2. Pick one method, not both.

## Run an assessment

1. Sign in. Open **Settings → Website** and review the saved target, permitted paths and exclusions.
2. Choose **New assessment**, enter `https://contnental-gym.vercel.app/`, and select **Quick**, **Standard** or **Custom**.
3. Confirm permission and start. Quick uses the crawler, Nmap, and passive ZAP checks; Standard selects all five tools; Custom allows individual checks. Optional depth, child-page and excluded-path controls bound crawling.
4. Watch the saved tool states. Failed or skipped does not mean clean.
5. After scanning, AI automatically prepares a consolidated report and confidence estimates if Groq is available. These stay attached to the assessment.
6. Use **Findings → Review** to inspect evidence, write notes, and choose **Confirm** or **False positive**. AI does not make the decision.
7. Open the saved assessment to **Export PDF**, or choose **More actions → Export HTML**. Reports include the logo, scope, counts, guidance, observation register and blank signature fields.

Active SQL checks require `ENABLE_ACTIVE_SCANS=true`, a backend recreation and explicit permission. They use only ZAP rule `40018` against eligible GET parameters, with bounded runtime and low attack strength. This is not SQLmap or an automated password attack. Leave Nmap unselected for Vercel's shared network infrastructure unless separately permitted.

You do not need to rescan a remote target merely to check installation: sign-in, health, Settings and empty history can be verified first. The pipeline shows crawler, Nmap, passive ZAP, optional SQL checks and automatic AI analysis with separate selected/skipped states.

### More maintenance commands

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

Legacy Gemini/Hugging Face/Ollama provider code is retained in the repository, but it is not used by the current automatic Groq report/confidence workflow. Do not obtain those provider keys for this local setup.

</details>
