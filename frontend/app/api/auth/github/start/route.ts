import { GH_STATE, GH_VERIFIER, cookieHeader, githubOAuthConfigured, oauthStartValues, redirect } from "../_lib";

export async function GET(request: Request) {
  if (!githubOAuthConfigured()) return redirect(request, "github_error=not_configured");
  const { state, verifier, challenge } = oauthStartValues();
  const params = new URLSearchParams({ client_id: process.env.GITHUB_CLIENT_ID!, redirect_uri: process.env.GITHUB_REDIRECT_URI!, scope: "read:user user:email repo", state, code_challenge: challenge, code_challenge_method: "S256" });
  const response = new Response(null, { status: 303, headers: { Location: `https://github.com/login/oauth/authorize?${params}`, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" } });
  response.headers.append("Set-Cookie", cookieHeader(GH_STATE, state, 600, request));
  response.headers.append("Set-Cookie", cookieHeader(GH_VERIFIER, verifier, 600, request));
  return response;
}
