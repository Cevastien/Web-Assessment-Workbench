import { createHmac, timingSafeEqual } from "node:crypto";

const GROQ_URL = "https://api.groq.com/openai/v1/chat/completions";
const PRIMARY_MODEL = "openai/gpt-oss-120b";
const FALLBACK_MODEL = "llama-3.3-70b-versatile";

type GroqCompletion = {
  choices?: { message?: { content?: string | null } }[];
};

function hasValidSession(request: Request): boolean {
  const secret = process.env.AUTH_SESSION_SECRET;
  const allowedEmails = new Set((process.env.GOOGLE_ALLOWED_EMAILS ?? "").split(",").map((email) => email.trim().toLowerCase()).filter(Boolean));
  const allowedDomains = new Set((process.env.GOOGLE_ALLOWED_DOMAINS ?? "").split(",").map((domain) => domain.trim().toLowerCase().replace(/^@/, "")).filter(Boolean));
  if (!secret || secret.length < 32 || (allowedEmails.size === 0 && allowedDomains.size === 0)) return false;
  const cookie = request.headers.get("cookie")?.split(";").map((part) => part.trim()).find((part) => part.startsWith("assessment_session="));
  if (!cookie) return false;
  const token = cookie.slice("assessment_session=".length);
  const separator = token.lastIndexOf(".");
  if (separator < 1) return false;
  const payload = token.slice(0, separator);
  const signature = token.slice(separator + 1);
  let claims: { sub?: unknown; email?: unknown; hd?: unknown; exp?: unknown };
  try {
    claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    return false;
  }
  const now = Math.floor(Date.now() / 1000);
  const email = typeof claims.email === "string" ? claims.email.toLowerCase() : "";
  const emailDomain = email.split("@").at(-1) ?? "";
  const emailAllowed = allowedEmails.has(email);
  const domainAllowed = allowedDomains.has(emailDomain) && claims.hd === emailDomain;
  if (typeof claims.sub !== "string" || !claims.sub || !email || (!emailAllowed && !domainAllowed) || !Number.isInteger(claims.exp) || (claims.exp as number) < now || (claims.exp as number) > now + 12 * 60 * 60 + 60) return false;
  const expected = createHmac("sha256", secret).update(payload).digest("hex");
  const providedBytes = Buffer.from(signature, "hex");
  const expectedBytes = Buffer.from(expected, "hex");
  return providedBytes.length === expectedBytes.length && timingSafeEqual(providedBytes, expectedBytes);
}

async function askGroq(apiKey: string, model: string): Promise<Response> {
  return fetch(GROQ_URL, {
    method: "POST",
    cache: "no-store",
    signal: AbortSignal.timeout(30_000),
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      model,
      messages: [{ role: "user", content: "hello" }],
      max_completion_tokens: 48,
    }),
  });
}

export async function POST(request: Request) {
  if (!hasValidSession(request)) {
    return Response.json({ detail: "Please sign in before testing the AI connection." }, { status: 401, headers: { "Cache-Control": "no-store" } });
  }
  const origin = request.headers.get("origin");
  const requestUrl = new URL(request.url);
  const forwardedHost = request.headers.get("x-forwarded-host")?.split(",")[0].trim();
  const forwardedProto = request.headers.get("x-forwarded-proto")?.split(",")[0].trim();
  const host = forwardedHost || request.headers.get("host") || requestUrl.host;
  const protocol = (forwardedProto || requestUrl.protocol).replace(/:$/, "");
  if (!origin || origin !== `${protocol}://${host}`) {
    return Response.json({ detail: "Use the Groq test from this website's Settings page." }, { status: 403 });
  }

  const length = Number(request.headers.get("content-length") ?? 0);
  if (length > 2048) return Response.json({ detail: "Invalid test request." }, { status: 413 });

  let apiKey: unknown;
  try {
    const body = await request.json();
    apiKey = body?.api_key;
  } catch {
    return Response.json({ detail: "Invalid test request." }, { status: 400 });
  }
  if (typeof apiKey !== "string" || apiKey.trim().length < 10 || apiKey.length > 512) {
    return Response.json({ detail: "Enter a valid Groq API key in first-time setup or AI settings." }, { status: 400 });
  }

  const key = apiKey.trim();
  try {
    let model = PRIMARY_MODEL;
    let response = await askGroq(key, model);
    if (response.status === 404) {
      model = FALLBACK_MODEL;
      response = await askGroq(key, model);
    }
    if (!response.ok) {
      const hint = response.status === 401 || response.status === 403
        ? "Groq did not accept this key. Check that you copied it correctly."
        : response.status === 429
          ? "Groq's request limit was reached. Wait a bit and retry."
          : `Groq returned an error (HTTP ${response.status}).`;
      return Response.json({ detail: hint }, { status: 502 });
    }

    const completion = await response.json() as GroqCompletion;
    const reply = completion.choices?.[0]?.message?.content?.trim();
    if (!reply) return Response.json({ detail: "Groq connected but returned no text. Try again." }, { status: 502 });
    return Response.json({ model, reply: reply.slice(0, 300) }, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return Response.json({ detail: "Could not reach Groq. Check the connection and try again." }, { status: 502 });
  }
}
