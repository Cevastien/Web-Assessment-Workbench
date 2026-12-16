"""Forward server JSONL logs to the local receiver without sending request secrets."""
import argparse
import hashlib
import hmac
import json
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

def event_for(line, site):
    row=json.loads(line)
    request=str(row.get("request") or "GET /").split()
    stamp=row.get("observed_at") or row.get("timestamp") or row.get("time_iso8601")
    if not stamp:
        raise ValueError("A server timestamp is required")
    observed=datetime.fromisoformat(stamp.replace("Z","+00:00"))
    if observed.tzinfo is None: raise ValueError("Timestamp needs timezone")
    return {"id":str(uuid.uuid5(uuid.NAMESPACE_URL,site+line)),"source":"website","site":site,
        "observed_at":observed.astimezone(timezone.utc).isoformat(),"source_ip":row.get("source_ip") or row.get("remote_addr") or "unknown",
        "address_trust":"server-reported","path":str(row.get("path") or row.get("uri") or request[1]).split("?")[0][:512],
        "method":row.get("method") or request[0],"status_code":int(row.get("status_code") or row.get("status") or 0),
        "event_type":row.get("event_type") or "http_request"}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file",required=True,type=Path)
    parser.add_argument("--env-file",type=Path,help="Private runtime file containing MONITOR_INGEST_KEY")
    parser.add_argument("--site",default="https://contnental-gym.vercel.app")
    parser.add_argument("--receiver",default="http://localhost:8011/monitoring/ingest")
    parser.add_argument("--follow",action="store_true")
    args=parser.parse_args();key=os.getenv("MONITOR_INGEST_KEY","")
    if args.env_file:
        for line in args.env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith("MONITOR_INGEST_KEY="):key=line.split("=",1)[1].strip()
    if len(key)<32:parser.error("Configure MONITOR_INGEST_KEY in the private environment file")
    with args.file.open(encoding="utf-8") as stream:
        for_count=0
        while True:
            line=stream.readline()
            if not line:
                if args.follow:time.sleep(1);continue
                break
            try:
                event=event_for(line,args.site)
                body=json.dumps({"events":[event]}).encode();stamp=str(int(time.time()))
                signature=hmac.new(key.encode(),stamp.encode()+b"."+body,hashlib.sha256).hexdigest()
                request=Request(args.receiver,data=body,headers={"Content-Type":"application/json","x-monitor-timestamp":stamp,"x-monitor-signature":signature})
                with urlopen(request,timeout=8) as response:accepted=json.loads(response.read())["accepted"]
                for_count+=accepted
            except (ValueError,KeyError,IndexError):
                print("Skipped an invalid log row; contents were not printed.")
        print(f"Forwarded {for_count} server events (duplicate events are ignored).")
if __name__=="__main__":main()
