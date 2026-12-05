import { googleConfigReady } from "../_lib";

export async function GET() {
  return Response.json({ configured: googleConfigReady() }, { headers: { "Cache-Control": "no-store" } });
}
