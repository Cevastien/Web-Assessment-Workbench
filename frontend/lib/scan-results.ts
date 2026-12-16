import { effectiveSeverity, severityOrder, summarizeFindings } from "./assessment-stats.ts";

export type ResultFinding = {
  id: string; scan_id: string; title: string; url: string; category: string;
  scanner_severity: string; effective_severity?: string; assessor_severity?: string | null;
  severity_override?: string | null; verification: string; retest_status?: string;
  ai_reviewed?: boolean; ai_analysis?: { result?: { explanation?: string } } | null;
  ai_review_sections?: Partial<Record<"explain" | "check" | "fix", { summary?: string }>>;
};
export type ResultScan = {
  id: string; target_id: string; status: string; source: string; created_at: string;
  configuration?: Record<string, unknown>; uploaded_by_surname?: string;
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
