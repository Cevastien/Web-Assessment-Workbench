export const STATE_COOKIE = "google_oauth_state";
export const NONCE_COOKIE = "google_oauth_nonce";
export const VERIFIER_COOKIE = "google_oauth_verifier";
export const COOKIE_PATH = "/api/auth/google";

export function secureCookieFor(request: Request) {
  const configured = process.env.AUTH_COOKIE_SECURE;
  if (configured !== undefined) return configured.toLowerCase() === "true";
  const forwardedProtocol = request.headers.get("x-forwarded-proto")?.split(",")[0].trim();
  return new URL(request.url).protocol === "https:" || forwardedProtocol === "https";
}

export function googleConfigReady() {
  return Boolean(
    process.env.GOOGLE_CLIENT_ID?.trim() &&
    process.env.GOOGLE_CLIENT_SECRET?.trim() &&
    process.env.GOOGLE_REDIRECT_URI?.trim() &&
    (process.env.AUTH_SESSION_SECRET?.length ?? 0) >= 32,
  );
}

export function readCookie(request: Request, name: string) {
  const item = request.headers.get("cookie")?.split(";").map((value) => value.trim()).find((value) => value.startsWith(`${name}=`));
  return item ? item.slice(name.length + 1) : "";
}

export function cookieHeader(name: string, value: string, maxAge: number, secure: boolean, path = COOKIE_PATH) {
  return `${name}=${value}; Path=${path}; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
}

export function clearOAuthCookies(headers: Headers, secure: boolean) {
  for (const name of [STATE_COOKIE, NONCE_COOKIE, VERIFIER_COOKIE]) {
    headers.append("Set-Cookie", cookieHeader(name, "", 0, secure));
  }
}

export function redirectWithError(request: Request, error: string, secure: boolean) {
  const headers = new Headers({
    Location: `/?google_error=${encodeURIComponent(error)}`,
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
  });
  clearOAuthCookies(headers, secure);
  return new Response(null, { status: 303, headers });
}
