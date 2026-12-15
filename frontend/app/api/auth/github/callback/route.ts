import { API_ORIGIN, GH_STATE, GH_VERIFIER, cookie, cookieHeader, githubOAuthConfigured, redirect, secureMatch } from "../_lib";

export async function GET(request: Request) {
  const url = new URL(request.url);
  if (!githubOAuthConfigured()) return redirect(request, "github_error=not_configured");
  if (url.searchParams.has("error")) return redirect(request, "github_error=cancelled");
  const code = url.searchParams.get("code") ?? "";
  const state = url.searchParams.get("state") ?? "";
  const expectedState = cookie(request, GH_STATE);
  const verifier = cookie(request, GH_VERIFIER);
  if (!code || code.length > 2048 || !secureMatch(state, expectedState) || !verifier) return redirect(request, "github_error=state");

  try {
    const completed = await fetch(`${API_ORIGIN}/auth/github/complete`, {
      method: "POST", cache: "no-store", signal: AbortSignal.timeout(15000),
      headers: { "Content-Type": "application/json", "X-Auth-Bridge": process.env.AUTH_SESSION_SECRET! },
      body: JSON.stringify({ code, redirect_uri: process.env.GITHUB_REDIRECT_URI, code_verifier: verifier }),
    });
    if (!completed.ok) {
      const status = completed.status === 401 ? "exchange" : completed.status === 503 ? "not_configured" : "backend_unavailable";
      return redirect(request, `github_error=${status}`);
    }
    const result = await completed.json() as { session?: unknown; repository_status?: string };
    if (typeof result.session !== "string" || result.session.length > 2048) return redirect(request, "github_error=exchange");
    const headers = new Headers({ Location: result.repository_status === "Matched" ? "/?github=connected" : "/?github=unverified", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
    headers.append("Set-Cookie", cookieHeader(GH_STATE, "", 0, request));
    headers.append("Set-Cookie", cookieHeader(GH_VERIFIER, "", 0, request));
    headers.append("Set-Cookie", cookieHeader("assessment_session", result.session, 12 * 60 * 60, request, "/"));
    return new Response(null, { status: 303, headers });
  } catch {
    return redirect(request, "github_error=network");
  }
}
