import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const GH_STATE = "github_oauth_state";
export const GH_VERIFIER = "github_oauth_verifier";
const SESSION_COOKIE = "assessment_session";
const DEFAULT_API_ORIGIN = process.env.NODE_ENV === "development" ? "http://localhost:8000" : "https://web-assessment-workbench-api.onrender.com";
export const API_ORIGIN = (process.env.ASSESSMENT_API_ORIGIN ?? DEFAULT_API_ORIGIN).replace(/\/$/, "");

export function cookie(request: Request, name: string) {
  const value = request.headers.get("cookie")?.split(";").map((part) => part.trim()).find((part) => part.startsWith(`${name}=`));
  return value ? value.slice(name.length + 1) : "";
}

export function cookieHeader(name: string, value: string, maxAge: number, request: Request, path = "/api/auth/github") {
  const secure = new URL(request.url).protocol === "https:" || request.headers.get("x-forwarded-proto")?.split(",")[0].trim() === "https";
  return `${name}=${value}; Path=${path}; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
}

export function redirect(request: Request, query: string, clear = true) {
  const response = new Response(null, { status: 303, headers: {
    Location: `/?${query}`, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
  } });
  if (clear) {
    response.headers.append("Set-Cookie", cookieHeader(GH_STATE, "", 0, request));
    response.headers.append("Set-Cookie", cookieHeader(GH_VERIFIER, "", 0, request));
  }
  return response;
}

export function secureMatch(a: string, b: string) {
  const left = Buffer.from(a), right = Buffer.from(b);
  return left.length === right.length && left.length > 0 && timingSafeEqual(left, right);
}

export function oauthStartValues() {
  const state = randomBytes(32).toString("hex");
  const verifier = randomBytes(48).toString("base64url");
  return { state, verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

export function githubOAuthConfigured() {
  return Boolean(process.env.GITHUB_CLIENT_ID?.trim() && process.env.GITHUB_CLIENT_SECRET?.trim() && process.env.GITHUB_REDIRECT_URI?.trim() && (process.env.AUTH_SESSION_SECRET?.length ?? 0) >= 32);
}

export function sessionCookie(request: Request) { return cookie(request, SESSION_COOKIE); }
