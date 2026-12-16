import { effectiveSeverity, severityOrder, summarizeFindings } from "./assessment-stats.ts";

export type ResultFinding = {
  id: string; scan_id: string; title: string; url: string; category: string;
  scanner_observation?: Record<string,unknown>;
  scanner_severity: string; effective_severity?: string; assessor_severity?: string | null;
  severity_override?: string | null; verification: string; retest_status?: string;
  ai_reviewed?: boolean; ai_analysis?: { result?: { explanation?: string } } | null;
  ai_review_sections?: Partial<Record<"explain" | "check" | "fix", { summary?: string }>>;
};
export type ResultScan = {
  id: string; target_id: string; status: string; source: string; created_at: string;
  configuration?: Record<string, unknown>; uploaded_by_surname?: string;
  ai_report?: ScanAiReport | null;
  ai_confidence?: AiConfidenceReport | null;
  discovered_endpoints?: string[];
  execution?: { progress?: number; detail?: string; tool_results?: Record<string, { status: string; findings: number; detail?: string }> | null };
};
export function scanResults(scanId: string, allFindings: readonly ResultFinding[]) {
  const rows = allFindings.filter(row => row.scan_id === scanId);
  const groups = new Map<string, { key: string; title: string; severity: ReturnType<typeof effectiveSeverity>; category: string; rows: ResultFinding[] }>();
  for (const row of rows) {
    const severity = effectiveSeverity(row);
    const key = JSON.stringify([row.title, severity, row.category]);
    const group = groups.get(key) ?? { key, title: row.title, severity, category: row.category, rows: [] };
    group.rows.push(row); groups.set(key, group);
  }
  return { rows, summary: summarizeFindings(rows), groups: [...groups.values()].sort((a,b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity) || a.title.localeCompare(b.title)) };
}
export function scanLabel(scan: ResultScan, name = "Website") {
  return `${name} · ${new Date(scan.created_at).toLocaleString()} · ${scan.id.slice(0,8)}`;
}

export type CodeExample = {kind:"check"|"fix"|"verify";label:string;language:string;code:string;where_to_use:string;expected_result:string;file_path?:string|null};
export type ScanGuidance = { group_id: string; title: string; severity: string; plain_english: string; technical_details: string;
  how_to_check: { action: string; expected_result: string }[]; how_to_fix: string[];
  verify_fix: { action: string; expected_result: string }[]; false_positive_notes: string; evidence_to_record: string[]; code_examples?:CodeExample[] };
export type ScanAiReport = { code_upgrade_failed?:boolean; code_upgrade_detail?:string; status: string; schema_version?: number; detail?: string; summary?: string; provider?: string; model?: string; generated_at?: string;
  coverage?: { total_findings: number; total_groups: number; groups_analyzed: number };
  priorities?: { title: string; reason: string; recommended_action: string }[];
  next_steps?: string[]; limitations?: string[]; guidance?: ScanGuidance[] };

export type AiConfidenceReport = {status:string;provider?:string;model?:string;generated_at?:string;detail?:string;basis?:string;estimates?:Record<string,{percent:number;reason:string;profile_id?:string;shared_observations?:number}>;coverage?:{total_findings:number;assessed_findings:number;profiles:number}};
