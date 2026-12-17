"use client";

import { useEffect, useRef, useState } from "react";
import { Check, Globe, LoaderCircle, Radar, ShieldCheck, Square, Sparkles, Database, FolderSearch } from "lucide-react";
import { selectedPipelineStages } from "@/lib/scan-config";
import styles from "./live-assessment.module.css";

type Execution = {
  scan_id: string; status: string; stage: string; progress: number;
  detail?: string; discovered_endpoints: string[]; passive_records_remaining?: number;
  tool_results?: Record<string, { status: string; findings: number; detail?: string }>;
  network_ports?: { port: number; protocol: string; state: string; service: string }[];
};
const stages = [
  { id: "crawler", name: "Website crawler", description: "Linked URLs within the approved scope", icon: Globe },
  { id: "nmap", name: "Nmap port scan", description: "TCP connect scan of the host’s web ports", icon: Radar },
  { id: "zap", name: "OWASP ZAP", description: "Passive HTTP-response security checks", icon: ShieldCheck },
  { id: "sqli", name: "SQL injection", description: "Active tests using ZAP SQL rule 40018", icon: Database },
  { id: "dir_bruter", name: "Dir Bruter", description: "Bounded common-path discovery; wildcard responses filtered", icon: FolderSearch },
  { id: "ai", name: "AI analysis", description: "One consolidated report after the scan tools", icon: Sparkles },
] as const;

export function LiveAssessment({ scanId, targetName, onReview, onBack, onComplete }: {
  scanId: string; targetName: string; onReview: () => void; onBack: () => void; onComplete: () => void;
}) {
  const completeRef = useRef(onComplete);
  const completedRef = useRef(false);
  useEffect(() => { completeRef.current = onComplete; }, [onComplete]);
  const [execution, setExecution] = useState<Execution | null>(null);
  const [connectionError, setConnectionError] = useState("");
  const [actionError, setActionError] = useState("");
  const [stopping, setStopping] = useState(false);
  const [unavailable, setUnavailable] = useState(false);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    const controller = new AbortController();
    let failures = 0;
    async function refresh() {
      let terminal = false;
      try {
        const response = await fetch(`/backend/scans/${scanId}/progress`, { cache: "no-store", credentials: "same-origin", signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]) });
        if (response.status === 401) {
          terminal = true;
          window.dispatchEvent(new Event("assessment-session-expired"));
          return;
        }
        if (response.status === 404 || response.status === 403) {
          terminal = true; setUnavailable(true);
          throw new Error(response.status === 404 ? "This assessment could not be found. Return to the overview to choose another." : "You do not have access to this assessment.");
        }
        if (!response.ok) throw new Error("Scan progress is temporarily unavailable. Reconnecting…");
        const result = await response.json() as Execution;
        if (disposed) return;
        setExecution(result);
        setUnavailable(false); failures = 0;
        setConnectionError("");
        terminal = result.status !== "running";
        if (terminal && !completedRef.current) { completedRef.current = true; completeRef.current(); }
      } catch (error) {
        failures++;
        if (!disposed) setConnectionError(error instanceof Error ? error.message : "Could not retrieve crawler progress.");
      } finally {
        if (!disposed && !terminal) timer = setTimeout(refresh, Math.min(2000 * (failures + 1), 10000));
      }
    }
    void refresh();
    return () => { disposed = true; controller.abort(); clearTimeout(timer); };
  }, [scanId, retry]);

  async function stop() {
    setStopping(true); setActionError("");
    try {
      const response = await fetch(`/backend/scans/${scanId}/cancel`, { method: "POST", credentials: "same-origin" });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "The assessment could not be stopped.");
      }
    } catch (error) { setActionError(error instanceof Error ? error.message : "Could not stop assessment."); setStopping(false); }
  }

  const status = execution?.status ?? (unavailable ? "unavailable" : "connecting");
  const complete = status === "complete";
  const interrupted = status === "failed" || status === "cancelled";
  const percent = execution?.progress ?? 0;
  const visibleStages = selectedPipelineStages(stages, execution?.tool_results);
  const completedTools = visibleStages.filter(stage => execution?.tool_results?.[stage.id]?.status === "complete").length;
  const selectedTools = execution ? visibleStages.length : 0;
  const urls = execution?.discovered_endpoints ?? [];
  return <section className={`panel ${styles.root}`} aria-live="polite">
    <div className={styles.header}>
      <div><div className="eyebrow">LIVE WEBSITE ASSESSMENT</div><h2>{complete ? "Assessment complete" : status === "connecting" ? "Connecting to assessment" : unavailable ? "Assessment unavailable" : interrupted ? status === "cancelled" ? "Assessment stopped" : "Assessment failed" : "Assessing your website"}</h2><p>{targetName}</p></div>
      <span className={`pill ${complete ? "completed" : "processing"}`}>{status === "running" && <LoaderCircle size={14} className={styles.spinner} />}{complete ? "Ready to review" : unavailable ? "Unavailable" : status === "connecting" ? "Connecting" : interrupted ? "Incomplete" : stopping ? "Stopping…" : "Running"}</span>
    </div>
    <div className={styles.progressLabel}><span>{complete ? "Checks complete" : interrupted ? "Assessment incomplete" : execution?.stage === "save" ? "Saving evidence" : stages.find(stage => stage.id === ({ crawl: "crawler", passive: "zap" }[execution?.stage ?? ""] ?? execution?.stage))?.name ?? "Connecting to scanner"}</span><strong>{percent}%</strong></div>
    <progress className={styles.progress} value={percent} max={100} aria-label="Assessment progress" />
    <p>{selectedTools ? `${completedTools} / ${selectedTools} pipeline stages completed` : "Loading tool status…"}</p>
    <div className={styles.pipeline}>
      {visibleStages.map(stage => {
        const tool = execution?.tool_results?.[stage.id];
        const done = tool?.status === "complete";
        const active = status === "running" && tool?.status === "running";
        const label = done ? stage.id === "ai" ? "Scan report ready" : `${tool.findings} observations` : tool?.status === "skipped" ? "Not selected" : active ? "Running" : tool?.status === "unavailable" ? "Unavailable" : tool?.status === "cancelled" ? "Stopped" : tool?.status === "failed" ? "Failed" : interrupted ? "Incomplete" : "Waiting";
        const Icon = stage.icon;
        return <div key={stage.id} className={`${styles.tool} ${done ? styles.done : active ? styles.active : ""}`}>
          {done ? <Check size={20} /> : <Icon size={20} />}<b>{stage.name}</b><small>{label}</small><span>{tool?.detail ?? stage.description}</span>
        </div>;
      })}
    </div>
    {execution?.stage === "passive" && <p>{execution.passive_records_remaining ?? 0} HTTP responses awaiting passive analysis.</p>}
    {(connectionError || actionError || execution?.detail) && <div role="alert" className={styles.error}>{actionError || connectionError || execution?.detail}{connectionError && <button className="textbutton" onClick={() => setRetry(value => value + 1)}>Retry now</button>}</div>}
    <details className={styles.endpoints} open><summary>Discovered in-scope URLs <strong>{urls.length}</strong></summary>
      {urls.length ? <ul>{urls.map(url => <li key={url}><a href={url} target="_blank" rel="noreferrer">{url}</a></li>)}</ul> : <p>{status === "running" ? "URLs will appear as the crawler discovers them." : "No in-scope URLs were recorded."}</p>}
    </details>
    {Boolean(execution?.network_ports?.length) && <details className={styles.endpoints}><summary>Nmap port observations</summary><ul>{execution!.network_ports!.map(port => <li key={port.port}>{port.port}/{port.protocol} · {port.state} · {port.service || "Service not identified"}</li>)}</ul></details>}
    <p className={styles.note}>These are actual tool observations, not confirmed vulnerabilities. SQL injection tests run only within the approved context using a dedicated SQL-only policy. Open ports are inventory information. The crawler follows HTML links; authenticated and JavaScript-only routes need additional browser coverage.</p>
    <div className={styles.actions}><button className="secondary" onClick={onBack}>Back to overview</button>
      {status === "running" ? <button className="secondary" onClick={stop} disabled={stopping}><Square size={14} />{stopping ? "Stopping…" : "Stop assessment"}</button> : execution && <button className="primary" onClick={onReview}>Review findings</button>}
    </div>
  </section>;
}
