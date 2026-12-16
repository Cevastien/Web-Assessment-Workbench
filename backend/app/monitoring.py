"""Minimal request telemetry and explainable, reviewable security detections."""
import hashlib
import hmac
import ipaddress
import json
import os
import time
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select, or_, cast, String
from .models import TrafficEvent, SecurityAlert

RULES = {
    "login_burst": ("high", "Repeated failed logins", "Five or more failed sign-ins from one reported address within five minutes.", "Check the login audit trail and ask the account owner whether they made the attempts. An address may represent a shared network.", "Enable MFA where available, apply per-account and per-address login throttling, and review password resets. Do not block a shared address without checking."),
    "sensitive_path": ("medium", "Sensitive path probing", "A request targeted a configuration, repository, or database-backup path. This does not prove the file exists or was exposed.", "Check the response status and server logs without downloading secret files. Compare with a random missing path to identify generic denial pages.", "Keep secrets and repository metadata outside the web root and deny access at the server or hosting layer. Verify that no response includes file contents."),
    "request_burst": ("medium", "Rapid request activity", "Sixty requests from one reported address within one minute. It may be an authorized scanner or a busy shared network.", "Compare request timing and paths with scheduled scans, health checks, and normal traffic.", "Apply measured rate limits and caching, then test normal users and authorized scanners before tightening thresholds."),
    "access_denied": ("medium", "Repeated access denials", "Ten HTTP 401/403 responses from one reported address within five minutes.", "Review the requested paths and application access controls; expired sessions can also cause denials.", "Fix accidental permission errors or session failures. If probing is confirmed, apply application throttling and monitor the result."),
}

def utc(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)

def record_event(db, data):
    event_id = str(uuid.UUID(str(data.get("id") or uuid.uuid4())))
    if db.get(TrafficEvent, event_id):
        return False
    now = datetime.now(timezone.utc)
    observed = utc(data.get("observed_at") or now)
    if observed < now - timedelta(days=30) or observed > now + timedelta(minutes=5):
        return False
    address = str(data.get("source_ip") or "unknown")[:60]
    try:
        address = str(ipaddress.ip_address(address))
    except ValueError:
        address = "unknown"
    path = "/" + str(data.get("path") or "/").lstrip("/").split("?", 1)[0].split("#", 1)[0][:512]
    # Never retain usernames, passwords, request bodies, cookies, or query values.
    event = TrafficEvent(id=event_id, source=data["source"], site=str(data.get("site") or "")[:250],
        observed_at=observed, event_type=data.get("event_type", "http_request"), source_ip=address,
        address_trust=data.get("address_trust", "server-reported"), method=str(data.get("method", "GET"))[:12],
        path=path, status_code=int(data.get("status_code") or 0), user_agent="")
    db.add(event); db.flush()
    base = (TrafficEvent.source == event.source, TrafficEvent.source_ip == address,
            TrafficEvent.site == event.site, TrafficEvent.observed_at <= observed)
    def count(seconds, condition=None):
        query = select(func.count(TrafficEvent.id)).where(*base, TrafficEvent.observed_at >= observed - timedelta(seconds=seconds))
        return db.scalar(query.where(condition) if condition is not None else query) or 0
    matches = []
    if address != "unknown" and event.event_type == "login_failed" and count(300, TrafficEvent.event_type == "login_failed") >= 5:
        matches.append("login_burst")
    decoded = unquote(unquote(path)).lower()
    if any(piece in decoded for piece in ("/.env", "/.git", "/backup.sql", "/database.sql", "/wp-config.php")) or "../" in decoded:
        matches.append("sensitive_path")
    if address != "unknown" and count(60) >= 60:
        matches.append("request_burst")
    if address != "unknown" and event.status_code in (401,403) and count(300, TrafficEvent.status_code.in_([401,403])) >= 10:
        matches.append("access_denied")
    for rule in matches:
        previous = db.scalar(select(SecurityAlert).where(SecurityAlert.source == event.source, SecurityAlert.site == event.site,
            SecurityAlert.source_ip == address, SecurityAlert.rule == rule,
            SecurityAlert.last_seen >= observed - timedelta(minutes=5), SecurityAlert.status.in_(["open", "in_review"])))
        severity, title, reason, check, fix = RULES[rule]
        if previous:
            previous.last_seen = max(utc(previous.last_seen), observed)
            previous.event_count += 1
        else:
            db.add(SecurityAlert(id=str(uuid.uuid4()), source=event.source, site=event.site, source_ip=address,
                rule=rule, severity=severity, title=title, status="open", event_count=count(300, TrafficEvent.event_type == "login_failed") if rule == "login_burst" else count(60) if rule == "request_burst" else count(300, TrafficEvent.status_code.in_([401,403])) if rule == "access_denied" else 1, first_seen=observed, last_seen=observed,
                details={"reason": reason, "how_to_check": check, "how_to_fix": fix, "sample_path": path,
                         "address_trust": event.address_trust, "expected_result": "The underlying cause is verified in server logs, then retested after any change."}))
    return True

class EventInput(BaseModel):
    id: uuid.UUID
    source: str = Field(pattern="^(workbench|website)$")
    site: str = Field(max_length=250)
    observed_at: datetime
    event_type: str = Field(default="http_request", pattern="^(http_request|login_failed|login_success)$")
    source_ip: str = Field(default="unknown", max_length=60)
    address_trust: str = Field(default="server-reported", pattern="^(direct-peer|server-reported|forwarded-unverified)$")
    method: str = Field(default="GET", max_length=12)
    path: str = Field(max_length=512)
    status_code: int = Field(default=0, ge=0, le=599)

class EventBatch(BaseModel):
    events: list[EventInput] = Field(min_length=1, max_length=100)

class ReviewAlert(BaseModel):
    status: str = Field(pattern="^(open|in_review|confirmed|false_positive|resolved)$")
    notes: str = Field(default="", max_length=2000)

def build_router(get_db):
    router = APIRouter(prefix="/monitoring", tags=["Monitoring"])

    @router.post("/ingest")
    async def ingest(request: Request, db=Depends(get_db)):
        key = os.getenv("MONITOR_INGEST_KEY", "")
        stamp = request.headers.get("x-monitor-timestamp", "")
        try:
            if len(key) < 32 or abs(time.time() - int(stamp)) > 300:
                raise ValueError()
        except ValueError:
            raise HTTPException(401, "Monitoring signature is missing or expired.")
        raw = await request.body()
        if len(raw) > 150000:
            raise HTTPException(413, "Monitoring batch is too large.")
        expected = hmac.new(key.encode(), stamp.encode() + b"." + raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, request.headers.get("x-monitor-signature", "")):
            raise HTTPException(401, "Monitoring signature could not be verified.")
        try:
            batch = EventBatch.model_validate_json(raw)
        except ValueError:
            raise HTTPException(422, "Invalid monitoring event data.")
        count = 0
        for event in sorted(batch.events, key=lambda item: utc(item.observed_at)):
            if event.source == "website" and event.site.rstrip("/") != os.getenv("MONITOR_WEBSITE_URL", "https://contnental-gym.vercel.app").rstrip("/"):
                raise HTTPException(422, "Website source does not match the configured monitored website.")
            count += int(record_event(db, event.model_dump()))
        db.execute(delete(TrafficEvent).where(TrafficEvent.observed_at < datetime.now(timezone.utc)-timedelta(days=30)))
        db.commit()
        return {"accepted": count}

    @router.get("/overview")
    def overview(days: int = 7, source: str = "all", db=Depends(get_db)):
        if days not in (1,7,30) or source not in ("all","workbench","website"):
            raise HTTPException(422, "Choose a supported monitoring period and source.")
        now = datetime.now(timezone.utc)
        since = (now-timedelta(days=days-1)).replace(hour=0, minute=0, second=0, microsecond=0)
        event_query = select(TrafficEvent).where(TrafficEvent.observed_at >= since)
        alert_query = select(SecurityAlert).where(SecurityAlert.last_seen >= since)
        if source != "all":
            event_query = event_query.where(TrafficEvent.source == source)
            alert_query = alert_query.where(SecurityAlert.source == source)
        events = db.scalars(event_query.order_by(TrafficEvent.observed_at.desc()).limit(20000)).all()
        alerts = db.scalars(alert_query.order_by(SecurityAlert.last_seen.desc()).limit(1000)).all()
        source_state = []
        for name in ("workbench","website"):
            latest = db.scalar(select(TrafficEvent).where(TrafficEvent.source == name).order_by(TrafficEvent.observed_at.desc()).limit(1))
            source_state.append({"source":name, "status":"receiving" if latest and utc(latest.observed_at) > datetime.now(timezone.utc)-timedelta(minutes=10) else "idle" if latest else "waiting", "last_seen":latest.observed_at if latest else None})
        events = [row for row in events if source == "all" or row.source == source]
        alerts = [row for row in alerts if source == "all" or row.source == source]
        by_day = Counter(utc(row.observed_at).date().isoformat() for row in events)
        failed_by_day = Counter(utc(row.observed_at).date().isoformat() for row in events if row.event_type == "login_failed")
        statuses = Counter(row.status for row in alerts)
        return {"sources":source_state, "period_days":days, "retention_days":30,
            "summary":{"requests":len(events), "login_failures":sum(row.event_type == "login_failed" for row in events),
                "addresses":len({row.source_ip for row in events if row.source_ip != "unknown"}), "alerts":len(alerts),
                "open":sum(row.status in ("open","in_review") for row in alerts), "confirmed":statuses["confirmed"], "false_positive":statuses["false_positive"]},
            "status_counts":dict(statuses),
            "timeline":[{"date":(datetime.now(timezone.utc)-timedelta(days=offset)).date().isoformat(), "requests":by_day[(datetime.now(timezone.utc)-timedelta(days=offset)).date().isoformat()], "login_failures":failed_by_day[(datetime.now(timezone.utc)-timedelta(days=offset)).date().isoformat()]} for offset in reversed(range(days))],
            "alerts":[{"id":row.id,"source":row.source,"site":row.site,"source_ip":row.source_ip,"severity":row.severity,"title":row.title,"status":row.status,"event_count":row.event_count,"first_seen":row.first_seen,"last_seen":row.last_seen,"details":row.details,"notes":row.reviewer_notes} for row in alerts],
            "events":[{"id":row.id,"source":row.source,"source_ip":row.source_ip,"address_trust":row.address_trust,"path":row.path,"method":row.method,"status_code":row.status_code,"event_type":row.event_type,"observed_at":row.observed_at} for row in events[:100]],
            "limits":{"events":20000,"alerts":1000,"displayed_events":100}, "website":os.getenv("MONITOR_WEBSITE_URL", "https://contnental-gym.vercel.app")}

    @router.get("/events")
    def event_history(days: int = 7, source: str = "all", page: int = 1, page_size: int = 10,
                      q: str = "", kind: str = "all", db=Depends(get_db)):
        if days not in (1,7,30) or source not in ("all","workbench","website"):
            raise HTTPException(422, "Choose a supported monitoring period and source.")
        if page < 1 or page_size not in (10,25,50,100) or kind not in ("all","login","request") or len(q)>200:
            raise HTTPException(422, "Choose a valid event page, page size, event type and search.")
        since = (datetime.now(timezone.utc)-timedelta(days=days-1)).replace(hour=0,minute=0,second=0,microsecond=0)
        conditions = [TrafficEvent.observed_at >= since]
        if source != "all": conditions.append(TrafficEvent.source == source)
        if kind == "login": conditions.append(TrafficEvent.event_type.in_(["login_success","login_failed"]))
        if kind == "request": conditions.append(TrafficEvent.event_type.notin_(["login_success","login_failed"]))
        search = q.strip().lower()
        if search:
            conditions.append(or_(*(func.lower(column).contains(search, autoescape=True) for column in
                (TrafficEvent.source,TrafficEvent.source_ip,TrafficEvent.path,TrafficEvent.method,TrafficEvent.event_type,cast(TrafficEvent.status_code,String)))))
        total = db.scalar(select(func.count()).select_from(TrafficEvent).where(*conditions)) or 0
        pages = max(1, (total+page_size-1)//page_size)
        current = min(page,pages)
        rows = db.scalars(select(TrafficEvent).where(*conditions)
            .order_by(TrafficEvent.observed_at.desc(),TrafficEvent.id.desc())
            .offset((current-1)*page_size).limit(page_size)).all()
        return {"total":total,"page":current,"page_size":page_size,"total_pages":pages,
            "items":[{"id":row.id,"source":row.source,"source_ip":row.source_ip,"address_trust":row.address_trust,
                "path":row.path,"method":row.method,"status_code":row.status_code,"event_type":row.event_type,
                "observed_at":row.observed_at} for row in rows]}

    @router.patch("/alerts/{alert_id}")
    def review(alert_id: str, data: ReviewAlert, db=Depends(get_db)):
        row = db.get(SecurityAlert, alert_id)
        if not row: raise HTTPException(404, "Alert not found.")
        if data.status in ("confirmed","false_positive","resolved") and not data.notes.strip():
            raise HTTPException(422, "Record what you checked before completing this review.")
        row.status=data.status; row.reviewer_notes=data.notes; db.commit()
        return {"status":row.status}
    return router
