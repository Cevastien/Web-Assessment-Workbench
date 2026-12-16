// Import ONLY from a website's authentication backend or server middleware.
// Do not put MONITOR_INGEST_KEY in a NEXT_PUBLIC variable or browser bundle.
import { createHmac, randomUUID } from "node:crypto";
export async function emitSecurityEvent({sourceIp, path, eventType="http_request", statusCode=0, method="GET"}) {
  const key=process.env.MONITOR_INGEST_KEY;
  const receiver=process.env.MONITOR_RECEIVER_URL;
  if(!key || !receiver) return;
  const body=JSON.stringify({events:[{id:randomUUID(),source:"website",site:process.env.MONITOR_WEBSITE_URL||"https://contnental-gym.vercel.app",
    observed_at:new Date().toISOString(),source_ip:sourceIp||"unknown",address_trust:"server-reported",path:String(path||"/").split("?")[0],
    method,event_type:eventType,status_code:statusCode}]});
  const timestamp=String(Math.floor(Date.now()/1000));
  try { await fetch(receiver,{method:"POST",headers:{"Content-Type":"application/json","x-monitor-timestamp":timestamp,
    "x-monitor-signature":createHmac("sha256",key).update(timestamp+"."+body).digest("hex")},body,signal:AbortSignal.timeout(2000)}); }
  catch { /* Monitoring must never block authentication or normal requests. */ }
}
