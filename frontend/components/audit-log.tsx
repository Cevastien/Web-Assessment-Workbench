"use client";
import { useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, ClipboardList, LoaderCircle, RefreshCw, Search, X } from "lucide-react";
import { WorkbenchSelect } from "@/components/workbench-select";
import styles from "./audit-log.module.css";

type AuditEvent = {
  id: string; user_email: string; user_surname: string; action: string;
  scan_id?: string; finding_id?: string; finding_title: string; target_name: string; target_url: string;
  details: Record<string, unknown>; created_at: string | null;
};
type AuditPage = { events: AuditEvent[]; total: number; page: number; page_size: number; pages: number; actions: string[] };
const actionNames: Record<string, string> = {
  signed_in: "Signed in", signed_out: "Signed out", visited_workspace: "Opened workspace",
  target_registered: "Registered target", target_updated: "Updated target / scope",
  zap_scan_started: "Started scan", zap_scan_cancel_requested: "Requested scan stop",
  scan_ai_report_requested: "Requested scan AI analysis", finding_ai_reviewed: "Reviewed finding with AI",
  finding_reviewed: "Saved finding decision", finding_severity_adjusted: "Adjusted severity",
  finding_fix_implemented: "Recorded fix", finding_retested: "Recorded retest",
  finding_evidence_added: "Added evidence", report_uploaded: "Imported report",
  report_exported: "Exported report", report_deleted: "Deleted assessment",
  pentest_completed: "Marked assessment complete", finding_effort_started: "Started work timer",
  finding_effort_stopped: "Stopped work timer", final_presentation_selected: "Selected presentation finding",
  final_presentation_deselected: "Removed presentation finding",
};
const detailNames: Record<string, string> = {
  decision: "Decision", risk: "Severity", severity_override: "Assessor severity", scanner_severity: "Scanner severity",
  passed: "Retest passed", provider: "Provider", role: "Role", format: "Format", scope_urls: "Scope URLs",
  in_scope_count: "Included paths", excluded_count: "Excluded paths", findings_imported: "Imported findings",
  findings_deleted: "Deleted findings", findings_reviewed: "Reviewed findings", mode: "Mode",
  section: "AI section", duration_seconds: "Recorded seconds",
};
function actionLabel(value: string) { return actionNames[value] ?? value.replaceAll("_", " "); }
function detailValue(value: unknown) {
  if (value === true) return "Yes";
  if (value === false) return "No";
  if (value === null || value === undefined) return "Not recorded";
  return String(value).replaceAll("_", " ");
}
export function AuditLog() {
  const [query, setQuery] = useState("");
  const [action, setAction] = useState("");
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(25);
  const [refresh, setRefresh] = useState(0);
  const [result, setResult] = useState<AuditPage | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    setLoading(true); setError("");
    const timer = window.setTimeout(async () => {
      try {
        const params = new URLSearchParams({ page: String(page), page_size: String(size), search: query.trim(), action });
        const response = await fetch("/backend/audit-log?" + params, { credentials: "same-origin", cache: "no-store", signal: controller.signal });
        if (response.status === 401) window.dispatchEvent(new Event("assessment-session-expired"));
        if (!response.ok) throw new Error("Audit events could not be loaded. Try refreshing.");
        const data = await response.json() as AuditPage;
        if (!controller.signal.aborted) setResult(data);
      } catch (cause) {
        if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : "Audit events could not be loaded.");
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }, 250);
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [query, action, page, size, refresh]);
  const current = result?.page ?? 1;
  const pages = result?.pages ?? 1;
  return <section className={styles.root} aria-label="Audit log">
    <div className={styles.toolbar}>
      <label className={styles.search}><span className="sr-only">Search audit log</span><Search size={17} aria-hidden="true" /><input type="search" maxLength={200} placeholder="Search account, target, finding or scan ID…" value={query} onChange={event => { setQuery(event.target.value); setPage(1); }} /></label>
      <div className={styles.filter}><WorkbenchSelect aria-label="Filter audit action" value={action} onValueChange={value => { setAction(value); setPage(1); }}><option value="">All actions</option>{(result?.actions ?? []).map(value => <option value={value} key={value}>{actionLabel(value)}</option>)}</WorkbenchSelect></div>
      {(query || action) && <button className="secondary" type="button" onClick={() => { setQuery(""); setAction(""); setPage(1); }}><X size={15} />Clear</button>}
      <button className="secondary" type="button" disabled={loading} onClick={() => setRefresh(value => value + 1)}><RefreshCw size={15} />Refresh</button>
    </div>
    <div className={styles.summary} role="status"><span>{loading ? <><LoaderCircle size={14} className={styles.spinner} /> Loading events…</> : String(result?.total ?? 0) + " recorded " + (result?.total === 1 ? "event" : "events") + (query || action ? " match your filters" : "")}</span><small>Newest first · times shown in your local time</small></div>
    {error ? <p className={styles.error} role="alert">{error}</p> : <div className={"table-scroll " + styles.table} aria-busy={loading}>
      <table className="data-table"><caption className="sr-only">Recorded administrator and assessor actions</caption><thead><tr><th>When</th><th>Account</th><th>Action</th><th>Target / finding</th><th>Details</th></tr></thead><tbody>
        {result?.events.map(event => <tr key={event.id}>
          <td>{event.created_at ? <time dateTime={event.created_at} title={event.created_at}><b>{new Date(event.created_at).toLocaleDateString()}</b><small>{new Date(event.created_at).toLocaleTimeString()}</small></time> : "Not recorded"}</td>
          <td><b>{event.user_surname || "Unknown account"}</b><small>{event.user_email}</small></td>
          <td><span className={styles.action}>{actionLabel(event.action)}</span>{event.details.decision !== undefined && <small>{detailValue(event.details.decision)}</small>}</td>
          <td><b>{event.target_name || "Workspace"}</b>{event.finding_title && <small>{event.finding_title}</small>}{event.scan_id && <small className={styles.reference}>Scan {event.scan_id.slice(0, 8)}</small>}</td>
          <td><details className={styles.details}><summary>View details</summary><dl><dt>Event reference</dt><dd>{event.id}</dd>{event.scan_id && <><dt>Assessment</dt><dd>{event.scan_id}</dd></>}{event.finding_id && <><dt>Finding</dt><dd>{event.finding_id}</dd></>}{event.target_url && <><dt>Target URL</dt><dd>{event.target_url}</dd></>}{Object.entries(event.details).map(([key, value]) => <div key={key}><dt>{detailNames[key] ?? key.replaceAll("_", " ")}</dt><dd>{detailValue(value)}</dd></div>)}</dl></details></td>
        </tr>)}
        {!loading && !result?.events.length && <tr><td colSpan={5}><div className={styles.empty}><ClipboardList size={24} /><b>No events match your filters</b><span>Try another search or action. New actions appear after refresh.</span></div></td></tr>}
        {loading && !result && <tr><td colSpan={5}>Loading recorded activity…</td></tr>}
      </tbody></table>
    </div>}
    <div className={styles.pagination} aria-label="Audit log pagination">
      <div className={styles.pageSize}><label htmlFor="audit-page-size">Rows per page</label><WorkbenchSelect id="audit-page-size" aria-label="Audit rows per page" value={size} onValueChange={value => { setSize(Number(value)); setPage(1); }}>{[10, 25, 50].map(value => <option value={value} key={value}>{value}</option>)}</WorkbenchSelect><span>{result?.total ? String((current - 1) * size + 1) + "–" + Math.min(current * size, result.total) + " of " + result.total : "0 events"}</span></div>
      <div className={styles.controls}><button className="secondary" disabled={loading || current <= 1} onClick={() => setPage(current - 1)}><ChevronLeft size={15} />Previous</button><span>Page {current} of {pages}</span><button className="secondary" disabled={loading || current >= pages} onClick={() => setPage(current + 1)}>Next<ChevronRight size={15} /></button></div>
    </div>
    <p className={styles.note}>This is a read-only account activity record, not a visitor-monitoring feed. Shared logins identify the account used, not a specific person. Older actions are shown only where they were recorded.</p>
  </section>;
}
