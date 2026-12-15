# Web Assessment Workbench

1. Sign in with GitHub. The workbench checks access to the configured target repository.
2. Register a website you are authorized to assess. Define its in-scope and excluded paths, then confirm permission.
3. Import a ZAP JSON report for that website.
4. Review findings, evidence, AI explanations, and suggested fixes. Verify suggestions against the evidence before deciding.
5. Record your review decision and open Reports to view assessment results.

Use Settings to choose an AI provider. AI explanations depend on service availability and are advisory; they do not confirm vulnerabilities. Assess only systems for which you have explicit authorization.

## GitHub repository context

Create a GitHub OAuth App with callback URL `https://web-assessment-workbench.vercel.app/api/auth/github/callback`. Set `GITHUB_CLIENT_ID`, `GITHUB_REDIRECT_URI`, and `AUTH_SESSION_SECRET` in Vercel. Set `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_REDIRECT_URI`, and the same `AUTH_SESSION_SECRET` in Render. The OAuth App requests `read:user repo`; GitHub's `repo` scope can grant broader repository access than this workbench uses, while the workbench itself is bound to `earljonas/contnental-gym` on `main`.

GitHub is the workbench's only sign-in provider. After authentication, the backend verifies the configured repository and branch, pins the current commit SHA, and stores the OAuth token encrypted in the database. The token is never returned to the browser or sent to Groq. If the signed-in account cannot access the target repository, the workbench session still works and repository evidence is marked `UNVERIFIED repository`.
