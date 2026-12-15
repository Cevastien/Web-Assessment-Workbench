import { API_ORIGIN, GH_STATE, GH_VERIFIER, cookie, cookieHeader, githubOAuthConfigured, redirect, secureMatch, sessionCookie } from "../_lib";

export async function GET(request: Request) {
  const url = new URL(request.url);
  if (!githubOAuthConfigured()) return redirect(request, "github_error=not_configured");
  if (url.searchParams.has("error")) return redirect(request, "github_error=cancelled");
  const code = url.searchParams.get("code") ?? "";
  const state = url.searchParams.get("state") ?? "";
  const expectedState = cookie(request, GH_STATE);
  const verifier = cookie(request, GH_VERIFIER);
  const session = sessionCookie(request);
  if (!code || code.length > 2048 || !secureMatch(state, expectedState) || !verifier || !session) return redirect(request, "github_error=state");

  try {
    const exchange = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST", cache: "no-store", signal: AbortSignal.timeout(15000),
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ client_id: process.env.GITHUB_CLIENT_ID, client_secret: process.env.GITHUB_CLIENT_SECRET, code, redirect_uri: process.env.GITHUB_REDIRECT_URI, code_verifier: verifier }),
    });
    if (!exchange.ok) return redirect(request, "github_error=exchange");
    const tokenPayload = await exchange.json() as { access_token?: unknown; error?: string };
    if (typeof tokenPayload.access_token !== "string" || tokenPayload.access_token.length < 20 || tokenPayload.access_token.length > 2048) return redirect(request, "github_error=exchange");

    const connected = await fetch(`${API_ORIGIN}/auth/github/connect`, {
      method: "POST", cache: "no-store", signal: AbortSignal.timeout(20000),
      headers: { "Content-Type": "application/json", "X-Auth-Bridge": process.env.AUTH_SESSION_SECRET!, Cookie: `assessment_session=${session}` },
      body: JSON.stringify({ access_token: tokenPayload.access_token }),
    });
    if (!connected.ok) {
      const status = connected.status === 403 ? "repository" : connected.status === 401 ? "sign_in_required" : "backend_unavailable";
      return redirect(request, `github_error=${status}`);
    }
    const headers = new Headers({ Location: "/?github=connected", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
    headers.append("Set-Cookie", cookieHeader(GH_STATE, "", 0, request));
    headers.append("Set-Cookie", cookieHeader(GH_VERIFIER, "", 0, request));
    return new Response(null, { status: 303, headers });
  } catch {
    return redirect(request, "github_error=network");
  }
}
