import { timingSafeEqual } from "node:crypto";
import {
  NONCE_COOKIE,
  STATE_COOKIE,
  VERIFIER_COOKIE,
  clearOAuthCookies,
  cookieHeader,
  googleConfigReady,
  readCookie,
  redirectWithError,
  secureCookieFor,
} from "../_lib";

const SESSION_COOKIE = "assessment_session";
const SESSION_TTL_SECONDS = 12 * 60 * 60;
const DEFAULT_API_ORIGIN = process.env.NODE_ENV === "development" ? "http://localhost:8000" : "https://web-assessment-workbench-api.onrender.com";
const API_ORIGIN = (process.env.ASSESSMENT_API_ORIGIN ?? DEFAULT_API_ORIGIN).replace(/\/$/, "");

function matches(left: string, right: string) {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function GET(request: Request) {
  const url = new URL(request.url);
  const secure = secureCookieFor(request);
  if (!googleConfigReady()) return redirectWithError(request, "not_configured", secure);

  const state = url.searchParams.get("state") ?? "";
  const expectedState = readCookie(request, STATE_COOKIE);
  const nonce = readCookie(request, NONCE_COOKIE);
  const verifier = readCookie(request, VERIFIER_COOKIE);
  const code = url.searchParams.get("code") ?? "";
  if (!state || !expectedState || !matches(state, expectedState) || !nonce || !verifier) {
    return redirectWithError(request, "state", secure);
  }
  if (url.searchParams.has("error") || !code) return redirectWithError(request, "cancelled", secure);

  try {
    const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      cache: "no-store",
      signal: AbortSignal.timeout(15_000),
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: process.env.GOOGLE_CLIENT_ID!,
        client_secret: process.env.GOOGLE_CLIENT_SECRET!,
        redirect_uri: process.env.GOOGLE_REDIRECT_URI!,
        grant_type: "authorization_code",
        code_verifier: verifier,
      }),
    });
    if (!tokenResponse.ok) return redirectWithError(request, "exchange", secure);
    const tokens = await tokenResponse.json() as { id_token?: unknown };
    if (typeof tokens.id_token !== "string" || tokens.id_token.length > 10_000) {
      return redirectWithError(request, "exchange", secure);
    }

    const sessionResponse = await fetch(`${API_ORIGIN}/auth/google/session`, {
      method: "POST",
      cache: "no-store",
      signal: AbortSignal.timeout(15_000),
      headers: { "Content-Type": "application/json", "X-Auth-Bridge": process.env.AUTH_SESSION_SECRET! },
      body: JSON.stringify({ credential: tokens.id_token, nonce }),
    });
    if (!sessionResponse.ok) {
      const error = sessionResponse.status === 403 ? "not_allowed" : sessionResponse.status === 503 ? "not_configured" : "verify";
      return redirectWithError(request, error, secure);
    }
    const session = await sessionResponse.json() as { session?: unknown };
    if (typeof session.session !== "string" || session.session.length > 2048) {
      return redirectWithError(request, "verify", secure);
    }

    const headers = new Headers({ Location: "/", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
    clearOAuthCookies(headers, secure);
    headers.append("Set-Cookie", cookieHeader(SESSION_COOKIE, session.session, SESSION_TTL_SECONDS, secure, "/"));
    return new Response(null, { status: 303, headers });
  } catch {
    return redirectWithError(request, "network", secure);
  }
}
