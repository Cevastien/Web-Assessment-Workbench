"use client";
import { selectedPipelineStages } from "@/lib/scan-config";
import { ConfidenceLabel } from "../findings/confidence-label";
import { MetricCard } from "../metric-card";
import { DropdownMenu } from "radix-ui";
import { WorkbenchSelect } from "@/components/workbench-select";

import { useEffect, useRef, useState, type RefObject } from "react";
import { ArrowLeft, ArrowRight, Download, GitCompareArrows, RotateCw, ShieldCheck, Trash2, Sparkles, Globe, Radar, Database, ListChecks, CircleAlert, TriangleAlert, Info, ShieldAlert, OctagonAlert, Ellipsis, ChevronDown, FolderSearch } from "lucide-react";
import { severityOrder } from "@/lib/assessment-stats";
import { scanResults, type ResultFinding, type ResultScan } from "@/lib/scan-results";
import { AiSource } from "./ai-source";
import { InlineGuidance } from "./inline-guidance";
import { OwaspCards } from "./owasp-cards";
import styles from "./scan-results.module.css";

const tools = [{ id:"crawler", name:"Website crawler",icon:Globe }, { id:"nmap", name:"Nmap",icon:Radar }, { id:"zap", name:"OWASP ZAP",icon:ShieldCheck }, { id:"sqli", name:"SQL injection",icon:Database }, { id:"dir_bruter", name:"Dir Bruter",icon:FolderSearch }, { id:"ai", name:"AI analysis",icon:Sparkles }];
const severityIcons = {critical:OctagonAlert, high:TriangleAlert, medium:CircleAlert, low:ShieldAlert, informational:Info, unknown:CircleAlert};
const label = (value: string) => value === "informational" ? "Info" : value.charAt(0).toUpperCase() + value.slice(1);

export function ScanResults({ scan, target, findings, previous, onBack, onOpen, onRescan, onDelete, onAnalyze, initialTab = "Overview" }: {
  initialTab?: string; scan: ResultScan; target?: { name: string; url: string }; findings: ResultFinding[]; previous?: ResultScan;
  onBack: () => void; onOpen: (id: string) => void; onRescan: () => void; onDelete: () => void; onAnalyze: () => void;
}) {
  const autoStarted = useRef(false);
  useEffect(() => {
    if (!autoStarted.current && scan.status === "complete" && (!scan.ai_report || ["complete","failed"].includes(scan.ai_report.status) && (scan.ai_report.schema_version ?? 1) < 4 && !scan.ai_report.code_upgrade_failed || !scan.ai_confidence)) {
      autoStarted.current = true; onAnalyze();
    }
  }, [scan.id, scan.status, scan.ai_report, scan.ai_confidence, onAnalyze]);
  const [tab, setTab] = useState(initialTab);
  const [severity, setSeverity] = useState("all");
  const [query, setQuery] = useState("");
  const [compare, setCompare] = useState(false);
  const result = scanResults(scan.id, findings);
  const prior = previous ? scanResults(previous.id, findings) : null;
  const summary = result.summary;
  const pipeline = scan.execution?.tool_results ?? {};
  const visibleTools = selectedPipelineStages(tools, pipeline, scan.configuration);
  const selected = visibleTools.map(tool => pipeline[tool.id]);
  const completed = selected.filter(tool => tool?.status === "complete").length;
  const filtered = result.groups.filter(group => (severity === "all" || severity === group.severity) && `${group.title} ${group.category} ${group.rows.map(row => row.url).join(" ")}`.toLowerCase().includes(query.trim().toLowerCase()));
  const categories = [...new Set(result.rows.map(row => row.category || "Unclassified"))].sort();
  function openSeverity(value: string) { setSeverity(value); setTab("Findings"); }
  return <div className={styles.root}>
    <header className={`wb-scan-header ${styles.header}`}><div><span className={styles.eyebrow}>SCAN RESULTS · {scan.id.slice(0,8)}</span><h1>{target?.url ?? target?.name ?? "Website assessment"}</h1><p><span className={styles.status} data-state={scan.status}>{label(scan.status)}</span> {String(scan.configuration?.scan_type ?? "Saved")} scan · {new Date(scan.created_at).toLocaleString()} · {scan.uploaded_by_surname || "Unknown assessor"}</p></div>
      <div className={`wb-actions ${styles.actions}`}><a href={`/backend/reports/${scan.id}/pdf`} download><Download size={15} />Export PDF</a><DropdownMenu.Root><DropdownMenu.Trigger asChild><button type="button" aria-label="More scan actions"><Ellipsis size={16}/>More actions</button></DropdownMenu.Trigger><DropdownMenu.Portal><DropdownMenu.Content className="scan-actions-menu" align="end" sideOffset={8} collisionPadding={12}>{previous&&<DropdownMenu.Item onSelect={()=>setCompare(!compare)}><GitCompareArrows size={15}/>{compare?"Hide comparison":"Compare previous run"}</DropdownMenu.Item>}<DropdownMenu.Item asChild><a href={`/backend/reports/${scan.id}`} download><Download size={15}/>Export HTML</a></DropdownMenu.Item><DropdownMenu.Item onSelect={onRescan}><RotateCw size={15}/>Re-scan</DropdownMenu.Item><DropdownMenu.Separator/><DropdownMenu.Item className="destructive" disabled={scan.status==="running"} onSelect={onDelete}><Trash2 size={15}/>Delete assessment</DropdownMenu.Item></DropdownMenu.Content></DropdownMenu.Portal></DropdownMenu.Root></div>
    </header>
    {scan.status !== "complete" && <p className={styles.warning}>This scan is {scan.status}. Results are incomplete. {scan.execution?.detail}</p>}
    {compare && prior && previous && <section className={`wb-card ${styles.panel}`}><h2>Compared with the previous run</h2><p>{new Date(previous.created_at).toLocaleString()} · {previous.id.slice(0,8)}</p><div className={styles.comparison}>{severityOrder.map(level => <div key={level}><span>{label(level)}</span><b>{prior.summary.severity[level]} → {summary.severity[level]}</b></div>)}</div><p className={styles.note}>Counts compare the two saved runs. A lower count alone does not verify that a vulnerability was fixed.</p></section>}

    <div className={styles.tabs} role="tablist" aria-label="Scan result sections">{["Overview", "Findings", "OWASP categories", "AI analysis"].map(value => <button role="tab" id={`result-tab-${value.replaceAll(" ","-")}`} aria-controls="scan-result-panel" aria-selected={tab === value} key={value} onClick={() => setTab(value)}>{value}{value === "Findings" ? ` (${summary.total})` : ""}</button>)}</div>
    <div role="tabpanel" id="scan-result-panel" aria-labelledby={`result-tab-${tab.replaceAll(" ","-")}`}>
      {tab === "Overview" && <><div className={styles.cards} aria-label="Severity summary for this scan"><MetricCard className="wb-severity-card wb-severity-total" label="FINDINGS" value={summary.total} icon={<ListChecks size={17}/>} onClick={()=>openSeverity("all")}/>{severityOrder.filter(level=>level!=="unknown"||summary.severity.unknown>0).map(level=>{const Icon=severityIcons[level];return <MetricCard key={level} className="wb-severity-card" severity={level} label={label(level).toUpperCase()} value={summary.severity[level]} icon={<Icon size={17}/>} onClick={()=>openSeverity(level)}/>;})}</div>
    <div className={styles.reviewSummary}><span><CircleAlert size={15} strokeWidth={1.75} aria-hidden="true"/><b>{summary.needsReview}</b> awaiting review</span><span><ShieldCheck size={15} strokeWidth={1.75} aria-hidden="true"/><b>{summary.confirmed}</b> assessor confirmed</span><span><ListChecks size={15} strokeWidth={1.75} aria-hidden="true"/><b>{summary.solved}</b> verified fixes</span></div>
        {summary.criticalHigh>0?<section className={`wb-card ${styles.panel}`}><div className={styles.sectionHead}><h2>Critical & high findings</h2><button className={styles.back} onClick={() => openSeverity("all")}>View all findings<ArrowRight size={15} /></button></div>{result.groups.filter(group => ["critical","high"].includes(group.severity)).slice(0,10).map(group => <button className={styles.priority} key={group.key} onClick={() => onOpen(group.rows[0].id)}><span className={styles.badge} data-severity={group.severity}>{label(group.severity)}</span><b>{group.title}</b><span>{group.rows.length} observations</span><ArrowRight size={15} /></button>)}{summary.criticalHigh === 0 && <p>No critical or high severity findings were recorded in this scan.</p>}</section>:<p className={styles.quietNote}><Info size={15} aria-hidden="true"/>No critical or high severity observations were recorded in this scan.</p>}
        <details className={`wb-card ${styles.executionDetails}`} open={scan.status==="running"||scan.status==="failed"?true:undefined}><summary><div><b>Scan execution</b><span>{selected.length?`${completed} of ${selected.length} selected stages completed`:"Execution was not recorded"} · {scan.discovered_endpoints?.length??0} URLs</span></div><ChevronDown size={17} aria-hidden="true"/></summary><div className={styles.executionBody}><div className={styles.pipeline}>{visibleTools.map(tool => { const state = pipeline[tool.id]; return <div key={tool.id} className={`wb-inset ${styles.tool}`} data-state={state?.status ?? "unknown"}><tool.icon size={18} strokeWidth={1.75} aria-hidden="true"/><b>{tool.name}</b><span>{state ? label(state.status) : "Not recorded"}</span><small>{tool.id === "ai" ? state?.status === "complete" ? "Scan report ready" : state?.detail || "Runs after the scan tools" : tool.id === "crawler" ? `${scan.discovered_endpoints?.length ?? 0} recorded URLs` : state?.status === "skipped" ? "Not selected" : state ? `${state.findings} observations` : "—"}</small></div>; })}</div><details className={styles.executionUrls}><summary>Discovered URLs ({scan.discovered_endpoints?.length ?? 0})</summary><ul className={styles.urls}>{scan.discovered_endpoints?.map(url => <li key={url}>{url}</li>)}</ul></details></div></details>
      </>}
      {tab === "Findings" && <section className={`wb-card ${styles.panel}`}><div className={styles.filters}><label className={styles.filterField}>Search findings<input type="search" aria-label="Search this scan's findings" placeholder="Search findings or URLs…" value={query} onChange={event => setQuery(event.target.value)} /></label><label className={styles.filterField}>Severity<WorkbenchSelect aria-label="Severity in this scan" value={severity} onValueChange={nextValue => setSeverity(nextValue)}><option value="all">All severities</option>{severityOrder.map(level => <option key={level} value={level}>{label(level)} ({summary.severity[level]})</option>)}</WorkbenchSelect></label></div><p className={styles.note}>Grouped by finding type and severity within this scan. Expand a group to review individual URLs and evidence.</p>{filtered.map(group => <details className={styles.group} key={group.key}><summary><span className={styles.badge} data-severity={group.severity}>{label(group.severity)}</span><b>{group.title}</b><span>{group.rows.length} observations</span></summary><p>{group.category}</p>{group.rows.map(row => <div className={styles.occurrence} key={row.id}><span>{row.url}<small>{row.verification === "confirmed" ? row.retest_status === "passed" ? "Verified fix · passed human retest" : "Assessor confirmed" : row.verification === "rejected" ? "Not an issue" : "Needs review"}</small></span><ConfidenceLabel finding={row} scan={scan}/><button onClick={() => onOpen(row.id)}>Review<ArrowRight size={14} /></button></div>)}</details>)}{!filtered.length && <p>No findings match these filters in this scan.</p>}</section>}
      {tab === "OWASP categories" && <OwaspCards findings={result.rows} onCategory={value=>{setQuery(value);setSeverity("all");setTab("Findings");}}/>}

      {tab === "AI analysis" && <section className={`wb-card ${styles.panel}`}><h2>AI analysis for this scan</h2><AiSource report={scan.ai_report}/>
        {scan.ai_report?.status === "complete" ? <>
          <p>{scan.ai_report.summary}</p>
          <p className={styles.note}>One consolidated report · {scan.ai_report.provider} · {scan.ai_report.generated_at ? new Date(scan.ai_report.generated_at).toLocaleString() : ""} · {scan.ai_report.coverage?.total_findings ?? summary.total} observations across {scan.ai_report.coverage?.groups_analyzed ?? 0} / {scan.ai_report.coverage?.total_groups ?? 0} finding groups analyzed</p>
          <h2>Priorities</h2>{scan.ai_report.priorities?.map((priority,index) => <article className={styles.aiRow} key={index}><b>{index+1}. {priority.title}</b><span>{priority.reason}</span><p>{priority.recommended_action}</p></article>)}
          {scan.ai_report.guidance?.map(advice => <article className={`wb-card ${styles.panel}`} key={advice.group_id} style={{marginTop:16}}><h2>{advice.title}</h2><InlineGuidance report={scan.ai_report} title={advice.title}/></article>)}
          <h2 style={{marginTop:24}}>Next steps</h2><ol>{scan.ai_report.next_steps?.map((step,index) => <li key={index}>{step}</li>)}</ol>
          <h2 style={{marginTop:24}}>Limitations</h2><ul>{scan.ai_report.limitations?.map((step,index) => <li key={index}>{step}</li>)}</ul>
        </> : <><p>{scan.ai_report?.detail || "This older scan does not have a consolidated AI report yet. New scans generate one automatically."}</p><p>AI analysis starts automatically. If the service is unavailable, the saved scan remains available for human review.</p></>}
        <p className={styles.note} style={{marginTop:20}}>AI guidance does not confirm vulnerabilities, change severity, or mark fixes as verified. All scanner evidence and assessor decisions remain available.</p>
      </section>}

    </div>
  </div>;
}

export function ScanHistory({ scans, findings, targetFor, onOpen, searchRef }: { searchRef?: RefObject<HTMLInputElement | null>; scans: ResultScan[]; findings: ResultFinding[]; targetFor: (scan: ResultScan) => { name: string; url: string } | undefined; onOpen: (id: string) => void }) {
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("all");
  const rows = scans.filter(scan => (status === "all" || scan.status === status) && `${targetFor(scan)?.name} ${targetFor(scan)?.url} ${scan.id} ${scan.uploaded_by_surname ?? ""}`.toLowerCase().includes(query.trim().toLowerCase()));
  return <div className={styles.root}><div className={styles.librarySummary}><span><b>{scans.length}</b> assessments</span><span><b>{scans.filter(scan=>scan.status==="running").length}</b> running</span><span><b>{scans.filter(scan=>scan.status==="complete").length}</b> completed</span><small>Findings and AI analysis stay inside each run.</small></div><div className={`${styles.filters} ${styles.libraryFilters}`}><label className={styles.filterField}>Search assessments<input ref={searchRef} type="search" aria-label="Search assessments" placeholder="Search website, assessor or scan ID…" value={query} onChange={event => setQuery(event.target.value)} /></label><label className={styles.filterField}>Execution status<WorkbenchSelect aria-label="Scan execution status" value={status} onValueChange={nextValue => setStatus(nextValue)}><option value="all">All assessments</option>{["running","complete","failed","cancelled"].map(value => <option value={value} key={value}>{label(value)} ({scans.filter(scan => scan.status === value).length})</option>)}</WorkbenchSelect></label></div>{rows.map(scan => { const stats = scanResults(scan.id,findings).summary; const target=targetFor(scan); return <button className={`wb-card ${styles.historyRow}`} key={scan.id} onClick={() => onOpen(scan.id)}><div><b>{target?.url ?? target?.name ?? "Website assessment"}</b><p>{String(scan.configuration?.scan_type ?? "Saved")} scan · {new Date(scan.created_at).toLocaleString()} · {scan.id.slice(0,8)}</p><small>{scan.uploaded_by_surname || "Unknown assessor"} · {stats.total} findings · {stats.needsReview} need review</small></div><div className={styles.historyBadges}><span className={styles.status} data-state={scan.status}>{label(scan.status)}</span>{stats.criticalHigh > 0 ? <><span className={styles.badge} data-severity="critical">{stats.severity.critical} critical</span><span className={styles.badge} data-severity="high">{stats.severity.high} high</span></> : <small>0 critical / high</small>}<ArrowRight size={18} /></div></button>; })}{!rows.length && <section className={`wb-card ${styles.panel}`}>No assessments match these filters.</section>}</div>;
}
