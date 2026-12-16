# Web Assessment Workbench

1. Sign in with GitHub. The workbench checks access to the configured target repository.
2. Register a website you are authorized to assess. Define its in-scope and excluded paths, then confirm permission.
3. Select **New assessment**, choose **Run built-in website crawler and passive checks**, confirm permission, and start the assessment. The workbench launches ZAP from its backend; no desktop scanner or manual JSON upload is needed. Importing a saved ZAP JSON report remains available as a separate option.
4. Review findings, evidence, AI explanations, and suggested fixes. Verify suggestions against the evidence before deciding.
5. Record your review decision and open Reports to view assessment results.

Use Settings to choose an AI provider. AI explanations depend on service availability and are advisory; they do not confirm vulnerabilities. Assess only systems for which you have explicit authorization.

## Built-in website crawler

The Next.js UI controls a backend-hosted OWASP ZAP daemon. The crawler discovers linked URLs within the registered scope, waits for passive analysis, and saves actual observations and evidence to the existing findings database. The assessment page shows scanner progress, discovered URLs, failures, and a stop action. Existing review decisions, AI reviews, HTML reports, PDF exports, and JSON imports continue to use the same records.

For Docker, configure the existing GitHub OAuth settings and a non-default `ZAP_API_KEY` in your local environment, then run `docker compose up -d --build frontend backend database zap`. The backend uses `ZAP_BASE_URL=http://zap:8080` from Compose. Keep one backend process per scanner daemon: each run uses an isolated ZAP session and the backend serializes scan starts. A scanner timeout is an incomplete assessment, not a clean bill of health. If the API restarts during a run, use **View crawl progress → Stop assessment** before starting a new one.

For a local backend without Docker, run a ZAP daemon separately and set server-side `ZAP_BASE_URL` and `ZAP_API_KEY`. `ZAP_API_URL` remains a supported legacy alias. If Docker forwards a different external port to ZAP's listening port, set `ZAP_API_HOST_HEADER=zap` so ZAP identifies API calls correctly. The browser never receives the scanner key. A hosted Vercel frontend also needs a reachable, long-lived backend and ZAP daemon; this repository's current free Render configuration does not provision ZAP. Starting an assessment fails clearly when the scanner is unavailable.

This version provides a traditional link crawler and passive HTTP-response checks. It does not claim to run Nmap, Nuclei, authenticated browser crawling, active SQL injection, or the full multi-tool pipeline shown in other projects. JavaScript-only navigation and pages behind a sign-in require a browser/authentication integration. Findings remain observations until assessed by a person.

## GitHub repository context

Create a GitHub OAuth App with callback URL `https://web-assessment-workbench.vercel.app/api/auth/github/callback`. Set `GITHUB_CLIENT_ID`, `GITHUB_REDIRECT_URI`, and `AUTH_SESSION_SECRET` in Vercel. Set `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_REDIRECT_URI`, and the same `AUTH_SESSION_SECRET` in Render. The OAuth App requests `read:user repo`; GitHub's `repo` scope can grant broader repository access than this workbench uses, while the workbench itself is bound to `Cevastien/contnental-gym` on `main`.

GitHub is the workbench's only sign-in provider. After authentication, the backend verifies the configured repository and branch, pins the current commit SHA, and stores the OAuth token encrypted in the database. The token is never returned to the browser or sent to Groq. If the signed-in account cannot access the target repository, the workbench session still works and repository evidence is marked `UNVERIFIED repository`.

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
