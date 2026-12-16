export const severityOrder = ["critical", "high", "medium", "low", "informational", "unknown"] as const;
export type Severity = typeof severityOrder[number];

type FindingData = {
  effective_severity?: string;
  severity_override?: string | null;
  assessor_severity?: string | null;
  scanner_severity?: string;
  risk_level?: string;
  is_solved?: boolean;
  verification?: string;
  retest_status?: string;
  ai_reviewed?: boolean;
  ai_analysis?: { result?: unknown } | null;
  ai_review_sections?: Partial<Record<"explain" | "check" | "fix", { summary?: string }>>;
};

// The API supplies the effective values. Older snapshots and the local preview
// may only have the underlying fields. AI advice never overrides a decision.
export function effectiveSeverity(item: FindingData): Severity {
  for (const raw of [item.effective_severity, item.severity_override, item.assessor_severity, item.scanner_severity, item.risk_level]) {
    const value = String(raw ?? "").trim().toLowerCase();
    if (value === "info") return "informational";
    if (value === "critical-high") return "critical";
    if (value !== "unknown" && severityOrder.includes(value as Severity)) return value as Severity;
  }
  return "unknown";
}

export function hasAnyGroqReview(item: FindingData) {
  const result = item.ai_analysis?.result;
  return item.ai_reviewed ?? Boolean((result && typeof result === "object" && Object.keys(result).length) ||
    Object.values(item.ai_review_sections ?? {}).some((section) => String(section?.summary ?? "").trim()));
}

export function isSolved(item: FindingData) {
  return item.is_solved ?? (item.verification === "confirmed" && item.retest_status === "passed");
}

export function needsReview(item: FindingData) {
  return item.verification !== "confirmed" && item.verification !== "rejected";
}

export function summarizeFindings(rows: readonly FindingData[]) {
  const severity = { critical: 0, high: 0, medium: 0, low: 0, informational: 0, unknown: 0 };
  let pending = 0, analyzed = 0, awaitingDecision = 0, confirmed = 0, solved = 0, riskScore = 0, validatedRiskScore = 0;
  for (const row of rows) {
    const level = effectiveSeverity(row);
    severity[level]++;
    const weight = level === "critical" ? 4 : level === "high" ? 3 : level === "medium" ? 2 : level === "low" ? 1 : 0;
    riskScore += weight;
    const reviewed = hasAnyGroqReview(row);
    if (reviewed) analyzed++;
    if (needsReview(row)) {
      pending++;
      if (reviewed) awaitingDecision++;
    }
    if (row.verification === "confirmed") {
      confirmed++;
      validatedRiskScore += weight;
    }
    if (isSolved(row)) solved++;
  }
  return {
    severity, criticalHigh: severity.critical + severity.high, needsReview: pending,
    analyzed, awaitingDecision, confirmed, solved, riskScore, validatedRiskScore, total: rows.length,
  };
}

export function indexAssessments<T extends FindingData & { scan_id: string }>(
  scans: readonly { id: string; status: string }[], findings: readonly T[],
) {
  const grouped = new Map<string, T[]>();
  for (const finding of findings) {
    const rows = grouped.get(finding.scan_id) ?? [];
    rows.push(finding);
    grouped.set(finding.scan_id, rows);
  }
  return new Map(scans.map((scan) => {
    const rows = grouped.get(scan.id) ?? [];
    const stats = summarizeFindings(rows);
    const status = scan.status === "running" ? "Processing" : ["failed", "cancelled"].includes(scan.status) ? "Failed"
      : stats.needsReview ? "Needs Review" : "Completed";
    const aiStatus = !rows.length ? "No findings" : stats.analyzed === rows.length ? "Complete"
      : stats.analyzed ? `${stats.analyzed} / ${rows.length} analyzed` : "Pending";
    return [scan.id, { ...stats, rows, status, aiStatus }] as const;
  }));
}
