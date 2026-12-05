# Google sign-in setup

The workspace uses Google sign-in and allows only approved email addresses or verified Google Workspace domains. There is no public account registration. The API checks the signed session before it returns assessment data or accepts changes. The session cookie is HttpOnly, SameSite=Lax, and expires after 12 hours.

## Local setup

1. Copy `.env.example` to `.env`. Keep `.env` private; it is ignored by Git.
2. In Google Cloud Console, create an OAuth client ID with application type **Web application**.
3. Add `http://localhost:3000/api/auth/google/callback` as an authorized redirect URI for that client.
4. Copy the client ID and client secret into `.env` as `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`.
5. `GOOGLE_ALLOWED_DOMAINS` is set to `umindanao.edu.ph`. Access requires both an email ending in that domain and Google's matching Workspace-domain claim. To allow specific accounts instead, put full addresses in `GOOGLE_ALLOWED_EMAILS`.
6. Generate the session signing secret by running `python backend/create_auth_session_secret.py`, then put its output in `AUTH_SESSION_SECRET`.
7. Keep `GOOGLE_REDIRECT_URI=http://localhost:3000/api/auth/google/callback` and `AUTH_COOKIE_SECURE=false` for local HTTP.
8. Start the app with `docker compose up --build`, then open `http://localhost:3000` and choose **Continue with Google**.

The frontend completes Google's authorization-code flow and sends the returned ID token to the API for signature, audience, expiry, nonce, verified-email, and allowlist checks. Only after those checks does the API create the signed workspace session. The client secret and session secret stay on the server.

## Hosted website setup

For the frontend service, set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`, `GOOGLE_ALLOWED_DOMAINS=umindanao.edu.ph`, and `AUTH_SESSION_SECRET`. For the API service, set `GOOGLE_CLIENT_ID`, `GOOGLE_ALLOWED_DOMAINS=umindanao.edu.ph`, and the same `AUTH_SESSION_SECRET`. Set `AUTH_COOKIE_SECURE=true` on both services. Set the frontend's exact HTTPS callback URL in the Google OAuth client and use that same value for `GOOGLE_REDIRECT_URI`. Add the exact frontend origin to the API's `FRONTEND_ORIGINS`. Keep all secrets in the hosting provider's private environment settings; never commit or share them.

The `AUTH_SESSION_SECRET` must be at least 32 characters and must match between frontend and API. The Google client ID must also match in both services. After changing these settings, restart or redeploy the services so they take effect.

This login restricts access to the assessment workspace. It does not add login to the separately hosted Continental Fitness Gym site or guarantee that site is secure.
