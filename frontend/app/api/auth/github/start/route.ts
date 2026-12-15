import { API_ORIGIN, GH_STATE, GH_VERIFIER, cookieHeader, githubOAuthConfigured, oauthStartValues, redirect } from "../_lib";

export async function GET(request: Request) {
  if (!githubOAuthConfigured()) return redirect(request, "github_error=not_configured");
  const session = request.headers.get("cookie")?.split(";").map((part) => part.trim()).find((part) => part.startsWith("assessment_session="))?.slice("assessment_session=".length) ?? "";
  if (!session) return redirect(request, "github_error=sign_in_required");
  try {
    const status = await fetch(`${API_ORIGIN}/auth/session`, { headers: { Cookie: `assessment_session=${session}` }, cache: "no-store", signal: AbortSignal.timeout(8000) });
    if (!status.ok || !(await status.json()).authenticated) return redirect(request, "github_error=sign_in_required");
  } catch { return redirect(request, "github_error=backend_unavailable"); }

  const { state, verifier, challenge } = oauthStartValues();
  const params = new URLSearchParams({ client_id: process.env.GITHUB_CLIENT_ID!, redirect_uri: process.env.GITHUB_REDIRECT_URI!, scope: "read:user repo", state, code_challenge: challenge, code_challenge_method: "S256" });
  const response = new Response(null, { status: 303, headers: { Location: `https://github.com/login/oauth/authorize?${params}`, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" } });
  response.headers.append("Set-Cookie", cookieHeader(GH_STATE, state, 600, request));
  response.headers.append("Set-Cookie", cookieHeader(GH_VERIFIER, verifier, 600, request));
  return response;
}
