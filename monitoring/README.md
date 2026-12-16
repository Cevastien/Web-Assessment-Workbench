# Monitoring both applications

The local Workbench records page requests and authentication outcomes automatically. Security rules detect five failed logins in five minutes, sixty requests in one minute, repeated 401/403 responses, and sensitive-path probes. Detections remain unreviewed until an assessor checks them. Proxy addresses can be shared or unverified. These logs do not identify a person, prove a file exists, or prove an attack succeeded.

Gym monitoring starts only when authentic server events arrive. Scanning a website does not provide its visitor logs. No Gym deployment was changed by adding this feature.

## Local log forwarding

Export JSONL access logs from the Gym's server or hosting platform. Each row needs an ISO timestamp with timezone, source IP (when supplied by the server), path, method, HTTP status, and optionally `event_type` (`http_request`, `login_failed`, `login_success`). Do not export passwords, usernames, cookies, authorization headers, or request bodies. Provider-specific exports may need conversion to these fields.

```json
{"timestamp":"2026-12-17T04:30:00+08:00","remote_addr":"192.0.2.10","path":"/login","method":"POST","status":401,"event_type":"login_failed"}
```

Run on the same computer as the Workbench:

```powershell
python scripts/forward_access_logs.py --file C:\path\gym-access.jsonl --env-file .env --receiver http://localhost:8011/monitoring/ingest
```

Add `--follow` for an actively written local log file. Imports are signed, timestamp checked and deduplicated. The receiver accepts only the configured website. Request data is retained for 30 days. Chart totals are bounded at 20,000 events / 1,000 alerts per selected period. Traffic history is server-paginated with exact filtered counts; CSV exports contain the currently displayed page.

## Server integration

`server-events.mjs` is an original Node helper for the Gym authentication backend. Call `emitSecurityEvent` after the server verifies credentials, with `eventType: "login_failed"` and `statusCode: 401` for a failure, or `login_success` / `200` for success. The source address must come from the server's trusted networking context, never the login form. General access logs alone may not distinguish an actual failed login from a rendered login page.

Configure `MONITOR_INGEST_KEY`, `MONITOR_WEBSITE_URL` and `MONITOR_RECEIVER_URL` as server-only variables. The key already exists in the local runtime environment; it is never included in the repository or UI. A remotely deployed site cannot use this computer's `localhost` as its receiver. Until an approved, authenticated network connection or local log export is available, keep Gym status as waiting. The current local services remain bound to loopback.
