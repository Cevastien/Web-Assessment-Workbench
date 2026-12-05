import { createHash, randomBytes } from "node:crypto";
import {
  COOKIE_PATH,
  NONCE_COOKIE,
  STATE_COOKIE,
  VERIFIER_COOKIE,
  cookieHeader,
  googleConfigReady,
  redirectWithError,
  secureCookieFor,
} from "../_lib";

export async function GET(request: Request) {
  const secure = secureCookieFor(request);
  if (!googleConfigReady()) return redirectWithError(request, "not_configured", secure);

  const state = randomBytes(32).toString("hex");
  const nonce = randomBytes(32).toString("base64url");
  const verifier = randomBytes(48).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const params = new URLSearchParams({
    client_id: process.env.GOOGLE_CLIENT_ID!,
    redirect_uri: process.env.GOOGLE_REDIRECT_URI!,
    response_type: "code",
    scope: "openid email",
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
    prompt: "select_account",
  });
  const hostedDomain = process.env.GOOGLE_ALLOWED_DOMAINS?.split(",")[0]?.trim().toLowerCase().replace(/^@/, "");
  if (hostedDomain) params.set("hd", hostedDomain);
  const headers = new Headers({
    Location: `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`,
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
  });
  headers.append("Set-Cookie", cookieHeader(STATE_COOKIE, state, 600, secure));
  headers.append("Set-Cookie", cookieHeader(NONCE_COOKIE, nonce, 600, secure));
  headers.append("Set-Cookie", cookieHeader(VERIFIER_COOKIE, verifier, 600, secure));
  return new Response(null, { status: 303, headers });
}
