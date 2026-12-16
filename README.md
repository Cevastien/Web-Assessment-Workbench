# Web Assessment Workbench

1. Sign in with the local administrator username and password.
2. Register a website you are authorized to assess, define its scope and exclusions, and confirm permission.
3. Choose **New assessment**, paste your website URL, and select Quick (crawler + passive ZAP), Standard (all four tools), or Custom. Confirm permission and start the scan. Advanced crawl limits and excluded paths are optional.
4. Review saved evidence and assessor decisions, then export HTML or PDF reports.

JSON report uploads are disabled. Previously saved reports are retained. The browser never receives scanner or AI credentials. GitHub sign-in is disabled in local admin mode.

## Local admin setup

Set `AUTH_MODE=local`, `AUTH_SESSION_SECRET` (at least 32 random characters), `LOCAL_ADMIN_USERNAME`, and `LOCAL_ADMIN_PASSWORD_HASH` on the backend. Use `python backend/create_local_admin.py --env-file /path/to/local.env` to create or change the admin account with a hidden password prompt. Passwords require at least 12 characters and are salted with scrypt; only the hash is configured on the server. Password changes invalidate existing admin sessions. Sign-in uses an HttpOnly, SameSite cookie and is rate-limited.

The current local installation keeps its runtime settings and initial credentials under the user's private `.codex/runtime/Web-Assessment-Workbench` folder, outside this repository. Do not commit credentials. Set `ENABLE_ACTIVE_SCANS=true` locally to enable explicitly authorized SQL injection checks.

## Four-tool assessment pipeline

| Tool | Execution | Scope and evidence |
| --- | --- | --- |
| Website Crawler | OWASP ZAP traditional spider | Registered URLs and exclusions; bounded crawl depth and child pages |
| Nmap | Installed Nmap binary, TCP connect scan | Only the registered host's target web port plus 80/443; open ports are informational observations |
| OWASP ZAP | Passive scan rules | Actual crawler and scanner HTTP responses |
| SQL Injection | Dedicated ZAP policy with only rule 40018 enabled | Authorized GET parameters within the registered context; bounded time and low attack strength |

SQL injection checking shares the ZAP engine but has its own policy, execution status, and findings count. It is not represented as a separate SQLmap installation. Each tool's status is persisted; failures and skipped tools are never shown as successful. Reports preserve observations separately from confirmed vulnerabilities. HTML-link crawling does not cover JavaScript-only routes or authenticated browser state.

For Docker, configure your local environment and run `docker compose up -d --build frontend backend database zap`. Bind host ports to loopback. The backend uses `ZAP_BASE_URL=http://zap:8080` and an internal scanner key. Keep one backend process per ZAP daemon. If the scanner or backend restarts during a run, stop the incomplete assessment before starting another. The local setup uses port 3000 for the frontend and 8011 for the API to avoid the older Cyber Sentinel instance.

For a standalone backend, install Nmap and start a ZAP daemon, then configure `ZAP_BASE_URL` and `ZAP_API_KEY`. The legacy `ZAP_API_URL` name is supported. If external port forwarding changes ZAP's API port, set `ZAP_API_HOST_HEADER=zap`.

A hosted frontend alone cannot run scanner binaries. This work is intended for localhost/Docker; no deployment is required. AI review is optional and never confirms vulnerabilities automatically.

## Hosted Supabase test admin for the current target

The target site is `https://contnental-gym.vercel.app`. Synthetic users from `scripts/seed-local-test-users.mjs` exist only in local Supabase. Never deploy their passwords or run that script against hosted Supabase. For authorized `/admin` testing:

1. In the existing Supabase project used by Vercel Production, select **Resume project** if its status is paused. A paused Free project can be resumed from the Supabase dashboard within one year; if the project was deleted, it cannot be restored. If the project is active but over quota, resolve the limit before continuing.
2. In that project's **Authentication → Users**, create a dedicated test user and mark the email confirmed. Keep the password in a password manager.
3. Apply `supabase/patch-prevent-self-assigned-roles.sql` in that project's SQL Editor if it has not already been applied. Replace `YOUR_TEST_EMAIL` below and run this in the same project to grant only the required test account the super-admin role:

```sql
do $$
declare
  target_email text := lower('YOUR_TEST_EMAIL');
  target_user_id uuid;
begin
  select id into target_user_id from auth.users where lower(email) = target_email;
  if target_user_id is null then
    raise exception 'Create the confirmed test user in Supabase Auth first.';
  end if;

  update public.profiles
  set role = 'SUPER_ADMIN', branch_id = null
  where id = target_user_id;
  if not found then
    raise exception 'Profile is missing; check the auth user trigger and schema.';
  end if;

  insert into public.user_roles (user_id, role, branch_id, updated_at)
  values (target_user_id, 'SUPER_ADMIN', null, now())
  on conflict (user_id) do update
  set role = excluded.role, branch_id = null, updated_at = now();
end $$;
```

4. Sign in at the current target's `/login`; the app should route the account to `/admin`. Authenticate in ZAP before including `/admin` in an authorized scan.
5. If the old Supabase project is unrecoverable, create a replacement hosted Supabase project and restore an available backup if one exists. In Vercel **Project → Settings → Environment Variables**, set Production `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY` to the replacement project's values. Keep `SUPABASE_SERVICE_ROLE_KEY` server-only. Redeploy Production so the new values are applied, then repeat the schema, account, and role steps above. Do not change the target site URL or its repository binding.

Supabase's current restore/deletion guidance: [paused project restoration](https://supabase.com/docs/guides/platform/free-project-pausing) and [deleted project recovery limits](https://supabase.com/docs/guides/platform/delete-project). Vercel applies environment variable changes to new deployments, so redeploy after updating them: [managing environment variables](https://vercel.com/docs/environment-variables/managing-environment-variables).

The local URL-entry flow requires `ALLOW_CUSTOM_TARGETS=true` on the backend. Public HTTP(S) targets are validated; loopback and private-network addresses remain blocked, apart from the explicitly enabled training lab. SQL injection requires OWASP ZAP and explicit active-testing authorization. Unselected tools are reported as skipped.

## Reviewing separate scan runs

Open **Scans** (or **Findings**) and choose a run by its timestamp and scan ID. The results page shows severity counts, the recorded tool pipeline, grouped finding types, category counts, and saved AI guidance for that run only. Click a severity card to filter the groups, then expand a group to review each URL and its evidence. PDF and HTML exports contain only the selected scan. **Compare** shows severity counts against the preceding run for the same target. **Re-scan** opens the URL and tool configuration for confirmation before creating another run. Completed live scans open their results automatically.

## Automatic scan AI analysis

After the scanner tools finish, a fifth **AI analysis** stage generates one consolidated Groq report and saves it with the scan. It summarizes repeated finding types, priorities, recommended actions, next steps, and limitations. The report opens automatically and is included in PDF/HTML exports. Older completed scans can use **AI analysis → Analyze this scan** without repeating any scanner requests. Provider errors preserve the scan and allow an AI-only retry.

The report uses redacted grouped observations, severity totals, and sample URL paths, with at most 10 groups and a bounded input size. The report shows how many groups were analyzed. Raw HTTP evidence, request query values, authentication headers, and credentials are excluded. AI does not change finding severity, assessor decisions, or retest status.

## Traffic alerts and verification guidance

**Alerts** and **Alert analytics** record local Workbench traffic and authentication outcomes, with explainable rules for repeated failed logins, access denials, request bursts and sensitive-path probes. No visitor is automatically declared an attacker. Gym monitoring stays in a waiting state until server logs are connected; see [monitoring setup](monitoring/README.md).

AI guidance is generated automatically in a single scan report and displayed inline for each analyzed finding group: plain English, technical explanation, how to check, expected results, how to fix, verification of the fix, false-positive checks and evidence to record. Older report formats upgrade automatically when opened. Human decisions are never set by AI. The OWASP panel shows suggested mappings, not a claim of complete testing. Category names follow [OWASP Top 10:2025](https://top10.owasp.org/2025/) (CC BY 3.0).


## Printable assessment reports

Each scan exports its own PDF and self-contained HTML from the current saved assessment snapshot. Reports include the Pentest Workbench logo, A4 layout, executive summary, severity counts, scope, methodology, grouped finding types, consolidated AI check/fix guidance, an observations appendix, and blank assessor/reviewer organization, signature and date fields. PDF fonts are embedded; PDF headers and footers identify the assessment and page. HTML includes a Print / Save as PDF action and print styles. Signatures are completed manually; no approval or signature is invented.

## Dynamic monitoring charts

Alert analytics shows daily request counts and failed logins, plus the alert review-status distribution. Source and UTC calendar-period filters query recorded events; charts support keyboard inspection and a data table. There is no fabricated traffic. The receiver reports its row limits, and traffic-history CSV exports contain the currently displayed page after search and event-type filters. A waiting website source needs authentic server/hosting logs before its charts contain data.

Traffic and login history uses server pagination (10/25/50/100 rows), with exact filtered totals and stable ordering. The table searches across the selected period rather than only the latest 100 events. Older or searched pages pause automatic table refresh; the Refresh control reloads them. Connection setup details are expandable below the table.


### Workspace navigation

Overview shows a short summary and the three latest assessments. **Assessments** is the single searchable library for saved and running scans. Open a run to access its Overview, Findings, OWASP categories, AI analysis, HTML/PDF exports, comparison and re-scan actions. Individual finding evidence returns to that run’s Findings tab; findings and AI reports remain scoped to their assessment.

**Alerts** contains detection review and evidence notes. **Alert analytics** contains traffic charts, review outcome charts and paginated traffic/login history. Connection setup stays in an expandable section. Settings retains website scope, AI provider and appearance configuration.


### Human assessor review queue

**Findings** opens a dedicated review queue, initially scoped to the latest assessment. Change the assessment selector to inspect a different run or explicitly view all runs; each row keeps its URL and assessment ID. To review, Confirmed, False positives, Verified fixes and All filters show counts for the selected scope. Search, severity filtering and pagination remain available.

The direct decision flow is **Findings → Review → Confirm / False positive**. The evidence-note field receives focus when a finding opens. Scanner evidence and the saved AI guidance remain visible beside the decision form. Saving returns to the same queue, preserves its filters, updates the status counts and retains the backend audit record. Saving failures keep the note and display an error rather than closing the finding. A verified fix still requires a passed retest; confirming an observation does not mark it fixed.


### AI finding confidence

The Confidence column shows a saved **AI evidence-support estimate** from 0–100%, with model/provider attribution and reasoning in the finding detail. This is a subjective estimate, not a calibrated probability, attack likelihood, severity or assessor confirmation. Original scanner confidence remains separately recorded. Identical redacted evidence profiles can share an estimate; their shared-observation count is disclosed. No percentage is supplied for unavailable or unassessed findings.

Confidence runs automatically in bounded batches in the scan’s AI pipeline, including when an older saved report is opened for review. Existing consolidated guidance is reused. Inputs contain redacted descriptions, resource type, scanner confidence and an evidence-presence flag; raw request values, response contents and credentials are excluded. Coverage and failures remain explicit. The human assessor still decides whether the observation is confirmed or a false positive, and a verified fix still requires its retest.
