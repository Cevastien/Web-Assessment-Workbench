"use client";

import * as React from "react";
import { Check, ChevronLeft, LoaderCircle, Sparkles } from "lucide-react";

export type Decision = "confirmed" | "false_positive" | "accepted_risk" | "needs_info";

export type FindingExcerpt = {
  path: string;
  lineRange: string;
  snippet: string;
};

export type FindingAiReview = {
  explanation: string;
  whyItMatters?: string;
  fixStatus: string;
  fixLayer?: string;
  unverifiedReason?: string;
  fixSummary?: string;
  filePath?: string;
  code?: string;
  fixInstructions: string[];
  verificationSteps: string[];
  expectedResult?: string;
};

export type FindingReviewSection = {
  summary: string;
  steps: string[];
  citations: string[];
  expectedResult?: string;
  unverifiedReason?: string;
  proposalStatus?: string;
  filePath?: string;
  code?: string;
  diff?: string;
};

export type Finding = {
  id: string;
  title: string;
  severity: "informational" | "low" | "medium" | "high" | "critical";
  status: "to_review" | Decision;
  url: string;
  summary: string;
  repository?: string;
  branch?: string;
  commit?: string;
  repositoryStatus?: string;
  repositoryNote?: string;
  excerpts: FindingExcerpt[];
  aiReview?: FindingAiReview;
  reviewSections?: Partial<Record<"explain" | "check" | "fix", FindingReviewSection>>;
  assessorNote?: string;
};

const decisionLabels: Record<Decision, string> = {
  confirmed: "Confirmed",
  false_positive: "False positive",
  accepted_risk: "Accepted risk",
  needs_info: "Needs more information",
};

export function FindingDetail({
  finding,
  onReviewSection,
  sectionLoading = "",
  sectionError = "",
  onDecide,
  onBack,
}: {
  finding: Finding;
  onReviewSection: (section: "explain" | "check" | "fix", refresh: boolean) => Promise<boolean>;
  sectionLoading?: string;
  sectionError?: string;
  onDecide?: (decision: Decision, note: string) => void;
  onBack?: () => void;
}) {
  // A saved assessment stays hidden until this user deliberately requests Groq review.
  const [requestedSections, setRequestedSections] = React.useState<Record<string, boolean>>({});
  const [note, setNote] = React.useState(finding.assessorNote || "");
  React.useEffect(() => {
    setRequestedSections({});
    setNote(finding.assessorNote || "");
  }, [finding.id, finding.assessorNote]);

  async function reviewSection(section: "explain" | "check" | "fix", refresh = false) {
    if (await onReviewSection(section, refresh)) {
      setRequestedSections((current) => ({ ...current, [section]: true }));
    }
  }

  function saveDecision(value: Decision) {
    onDecide?.(value, note);
  }

  const severity = finding.severity === "informational" ? "Informational" : finding.severity[0].toUpperCase() + finding.severity.slice(1);
  const repoMatched = /matched|partial/i.test(finding.repositoryStatus || "");
  const reviewActions = [
    { key: "explain" as const, label: "Explain finding" },
    { key: "check" as const, label: "How to check" },
    { key: "fix" as const, label: "How to fix" },
  ];

  return (
    <div className="finding-detail-component panel">
      <button type="button" className="secondary finding-detail-back" onClick={onBack}>
        <ChevronLeft size={17} /> Findings
      </button>

      <header className="finding-detail-header">
        <div className="finding-detail-title-group">
          <div className="eyebrow">FINDING</div>
          <h1>{finding.title}</h1>
          <div className="finding-detail-meta">
            <span className={`finding-detail-chip severity-${finding.severity}`}>{severity}</span>
            <span className="finding-detail-chip">{finding.status === "to_review" ? "To review" : decisionLabels[finding.status]}</span>
            {finding.repository && <span className={`finding-detail-chip ${repoMatched ? "repo-matched" : "repo-unverified"}`}>{repoMatched ? "Repository matched" : "Repository unverified"}</span>}
          </div>
          {(finding.repository || finding.branch || finding.commit) && <p className="finding-detail-repo">
            {finding.repository || "Target repository"}{finding.branch ? ` · ${finding.branch}` : ""}{finding.commit ? ` · ${finding.commit.slice(0, 12)}` : ""}
          </p>}
        </div>
      </header>

      <section className="finding-detail-section">
        <h2>Finding summary</h2>
        <p>{finding.summary || "The uploaded ZAP report did not include a description for this finding."}</p>
        <p>Ask Groq for a finding-specific explanation, browser check, or fix proposal. Each action uses only the report evidence it needs; repository context is included for fix guidance when available.</p>
      </section>

      {finding.excerpts.length > 0 && <details className="finding-detail-evidence">
        <summary>Repository evidence <span>{finding.excerpts.length} excerpts</span></summary>
        <ol>{finding.excerpts.slice(0, 3).map((excerpt, index) => <li key={`${excerpt.path}-${index}`}>
          <b>{excerpt.path}:{excerpt.lineRange}</b>
          <pre>{excerpt.snippet}</pre>
        </li>)}</ol>
      </details>}
      {finding.excerpts.length === 0 && finding.repositoryNote && <p className="finding-detail-repo-note">{finding.repositoryNote}</p>}

      <section className="finding-detail-ai" aria-live="polite">
        <div className="finding-detail-ai-heading"><Sparkles size={17} /><div><h2>Groq review</h2><p>Choose a focused review. Each request uses only the evidence that section needs.</p></div></div>
        <div className="finding-groq-actions">{reviewActions.map((action) => {
          const active = requestedSections[action.key] ? finding.reviewSections?.[action.key] : undefined;
          const busy = sectionLoading === action.key;
          return <section className="finding-groq-section" key={action.key}>
            <div className="finding-groq-section-head"><h3>{action.label}</h3>
              <button type="button" className={active ? "secondary finding-review-again" : "primary"} disabled={busy} onClick={() => void reviewSection(action.key, Boolean(active))}>
                {busy ? <><LoaderCircle className="finding-spin" size={15} /> Asking Groq…</> : active ? "Review again" : action.label}
              </button>
            </div>
            {active && <div className="finding-groq-result"><p>{active.summary}</p>
              <p className="finding-detail-ai-disclaimer">AI-generated guidance · review against the evidence before acting.</p>
              {active.steps.length > 0 && <ol className="finding-detail-steps">{active.steps.map((step, index) => <li key={index}><span>{index + 1}</span>{step}</li>)}</ol>}
              {active.expectedResult && <p><b>What to look for:</b> {active.expectedResult}</p>}
              {active.proposalStatus && action.key === "fix" && <p><b>Proposal:</b> {active.proposalStatus === "supported" ? "Evidence supported; still requires human review" : active.proposalStatus === "no_fix" ? "No change recommended" : "AI suggestion · unverified proposal"}</p>}
              {active.filePath && <p><b>Repository file:</b> <code>{active.filePath}</code></p>}
              {active.diff && <pre className="finding-detail-code">{active.diff}</pre>}
              {!active.diff && active.code && <pre className="finding-detail-code">{active.code}</pre>}
              {active.unverifiedReason && <p className="finding-detail-unverified">Still unverified: {active.unverifiedReason}</p>}
              {active.citations.length > 0 && <details className="finding-groq-citations"><summary>Evidence Groq used</summary><ul>{active.citations.map((citation, index) => <li key={index}>{citation}</li>)}</ul></details>}
            </div>}
          </section>;
        })}</div>
        {sectionError && <p className="finding-detail-error" role="alert">{sectionError}</p>}
      </section>

      {onDecide && <aside className="finding-detail-decision">
        <h2>Your review decision</h2>
        <label htmlFor={`finding-note-${finding.id}`}>What did you check?</label>
        <textarea id={`finding-note-${finding.id}`} value={note} onChange={(event) => setNote(event.target.value)} placeholder="Write a short note about what you verified." rows={3} />
        <div className="finding-detail-decision-actions">
          <button type="button" className="primary" onClick={() => saveDecision("confirmed")}><Check size={16} /> Confirm</button>
          <button type="button" className="secondary" onClick={() => saveDecision("false_positive")}>False positive</button>
        </div>
      </aside>}
    </div>
  );
}
