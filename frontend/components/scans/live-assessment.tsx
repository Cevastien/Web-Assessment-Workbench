"use client";

import { useEffect, useState } from "react";
import { Check, Globe, LoaderCircle, Radar, ShieldCheck, Square } from "lucide-react";
import styles from "./live-assessment.module.css";

type Execution = {
  scan_id: string; status: string; stage: string; progress: number;
  detail?: string; discovered_endpoints: string[]; passive_records_remaining?: number;
};
const stages = [
  { id: "scope", name: "Scope validation", description: "Approved URLs and exclusions", icon: ShieldCheck },
  { id: "crawl", name: "Website crawler", description: "Discover linked pages within scope", icon: Globe },
  { id: "passive", name: "Passive security checks", description: "Analyze actual HTTP responses", icon: Radar },
] as const;
const order = ["queued", "scope", "crawl", "passive", "save", "complete"];

export function LiveAssessment({ scanId, targetName, onReview, onBack }: {
  scanId: string; targetName: string; onReview: () => void; onBack: () => void;
}) {
  const [execution, setExecution] = useState<Execution | null>(null);
  const [connectionError, setConnectionError] = useState("");
  const [actionError, setActionError] = useState("");
  const [stopping, setStopping] = useState(false);

  useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    const controller = new AbortController();
    async function refresh() {
      let terminal = false;
      try {
        const response = await fetch(`/backend/scans/${scanId}/progress`, { cache: "no-store", credentials: "same-origin", signal: controller.signal });
        if (response.status === 401) {
          window.dispatchEvent(new Event("assessment-session-expired"));
          return;
        }
        if (!response.ok) throw new Error("Could not retrieve crawler progress. Reconnecting…");
        const result = await response.json() as Execution;
        if (disposed) return;
        setExecution(result);
        setConnectionError("");
        terminal = result.status !== "running";
      } catch (error) {
        if (!disposed) setConnectionError(error instanceof Error ? error.message : "Could not retrieve crawler progress.");
      } finally {
        if (!disposed && !terminal) timer = setTimeout(refresh, 2000);
      }
    }
    void refresh();
    return () => { disposed = true; controller.abort(); clearTimeout(timer); };
  }, [scanId]);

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

  const status = execution?.status ?? "running";
  const complete = status === "complete";
  const interrupted = status === "failed" || status === "cancelled";
  const percent = execution?.progress ?? 0;
  const position = order.indexOf(execution?.stage ?? "queued");
  const urls = execution?.discovered_endpoints ?? [];
  return <section className={`panel ${styles.root}`} aria-live="polite">
    <div className={styles.header}>
      <div><div className="eyebrow">LIVE WEBSITE ASSESSMENT</div><h2>{complete ? "Assessment complete" : interrupted ? status === "cancelled" ? "Assessment stopped" : "Assessment failed" : "Crawling and analyzing your website"}</h2><p>{targetName}</p></div>
      <span className={`pill ${complete ? "completed" : "processing"}`}>{status === "running" && <LoaderCircle size={14} className={styles.spinner} />}{complete ? "Ready to review" : interrupted ? "Incomplete" : stopping ? "Stopping…" : "Running"}</span>
    </div>
    <div className={styles.progressLabel}><span>{complete ? "Checks complete" : interrupted ? "Assessment incomplete" : execution?.stage === "save" ? "Saving evidence" : stages.find(stage => stage.id === execution?.stage)?.name ?? "Connecting to scanner"}</span><strong>{percent}%</strong></div>
    <progress className={styles.progress} value={percent} max={100} aria-label="Assessment progress" />
    <div className={styles.pipeline}>
      {stages.map(stage => {
        const done = complete || (!interrupted && position > order.indexOf(stage.id));
        const active = !interrupted && execution?.stage === stage.id;
        const Icon = stage.icon;
        return <div key={stage.id} className={`${styles.tool} ${done ? styles.done : active ? styles.active : ""}`}>
          {done ? <Check size={20} /> : <Icon size={20} />}<b>{stage.name}</b><small>{done ? "Completed" : active ? "Running" : interrupted ? "Incomplete" : "Waiting"}</small><span>{stage.description}</span>
        </div>;
      })}
    </div>
    {execution?.stage === "passive" && <p>{execution.passive_records_remaining ?? 0} HTTP responses awaiting passive analysis.</p>}
    {(connectionError || actionError || execution?.detail) && <p role="alert" className={styles.error}>{actionError || connectionError || execution?.detail}</p>}
    <details className={styles.endpoints} open><summary>Discovered in-scope URLs <strong>{urls.length}</strong></summary>
      {urls.length ? <ul>{urls.map(url => <li key={url}><a href={url} target="_blank" rel="noreferrer">{url}</a></li>)}</ul> : <p>{status === "running" ? "URLs will appear as the crawler discovers them." : "No in-scope URLs were recorded."}</p>}
    </details>
    <p className={styles.note}>The built-in workflow sends your approved URLs to the backend scanner and stores its observations. This run uses a traditional link crawler and passive checks. It does not run Nmap, Nuclei, active SQL injection tests, or an authenticated browser crawl. Findings need assessor review.</p>
    <div className={styles.actions}><button className="secondary" onClick={onBack}>Back to overview</button>
      {status === "running" ? <button className="secondary" onClick={stop} disabled={stopping}><Square size={14} />{stopping ? "Stopping…" : "Stop assessment"}</button> : <button className="primary" onClick={onReview}>Review findings</button>}
    </div>
  </section>;
}
