import { githubOAuthConfigured } from "../_lib";

export async function GET() {
  return Response.json({ configured: githubOAuthConfigured() }, { headers: { "Cache-Control": "no-store" } });
}
