# Web Assessment Workbench

1. Sign in with an approved Google Workspace account.
2. Register a website you are authorized to assess. Define its in-scope and excluded paths, then confirm permission.
3. Import a ZAP JSON report for that website.
4. Review findings, evidence, AI explanations, and suggested fixes. Verify suggestions against the evidence before deciding.
5. Record your review decision and open Reports to view assessment results.

Use Settings to choose an AI provider. AI explanations depend on service availability and are advisory; they do not confirm vulnerabilities. Assess only systems for which you have explicit authorization.

## GitHub repository context

Create a GitHub OAuth App with callback URL `https://web-assessment-workbench.vercel.app/api/auth/github/callback`. Set `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, and `GITHUB_REDIRECT_URI` in the Vercel server environment. Set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` in the Render API environment as well, and keep `AUTH_SESSION_SECRET` identical between Vercel and Render. The OAuth App requests `read:user repo`; GitHub's `repo` scope can grant broader repository access than this workbench uses, while the workbench itself is bound to `earljonas/contnental-gym` on `main`.

Users connect GitHub from **Settings → Repository access**. For local OAuth testing, temporarily register `http://localhost:3000/api/auth/github/callback` as the OAuth App callback and set that value as `GITHUB_REDIRECT_URI`; an OAuth App has one callback URL at a time. Tokens are encrypted in the workbench database and are not returned to the browser or sent to Groq.
