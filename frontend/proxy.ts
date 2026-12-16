import { createHmac, randomUUID } from "node:crypto";
import { NextResponse, type NextRequest, type NextFetchEvent } from "next/server";

// Server-only telemetry: navigation metadata, never cookies, queries or bodies.
export function proxy(request: NextRequest, event: NextFetchEvent) {
  const key = process.env.MONITOR_INGEST_KEY;
  if (key && request.headers.get("next-router-prefetch") !== "1") {
    const stamp = String(Math.floor(Date.now()/1000));
    const body = JSON.stringify({events:[{id:randomUUID(), source:"workbench", site:"http://localhost:3000",
      observed_at:new Date().toISOString(), event_type:"http_request", method:request.method,
      path:request.nextUrl.pathname.slice(0,512), status_code:0,
      source_ip:request.headers.get("x-forwarded-for")?.split(",")[0].trim() || "unknown", address_trust:"forwarded-unverified"}]});
    const signature = createHmac("sha256",key).update(`${stamp}.${body}`).digest("hex");
    event.waitUntil(fetch(`${process.env.ASSESSMENT_API_ORIGIN || "http://backend:8000"}/monitoring/ingest`, {
      method:"POST", headers:{"Content-Type":"application/json","x-monitor-timestamp":stamp,"x-monitor-signature":signature},
      body, signal:AbortSignal.timeout(1500),
    }).catch(() => undefined));
  }
  return NextResponse.next();
}
export const config = {matcher:["/((?!backend|api|_next|brand|icon|favicon).*)"]};
