"use client";

import * as React from "react";
import { ArrowLeft, Check, ChevronLeft, LoaderCircle, Sparkles } from "lucide-react";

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
  const [activeSection, setActiveSection] = React.useState<"explain" | "check" | "fix" | null>(null);
  const [showReviewError, setShowReviewError] = React.useState(false);
  React.useEffect(() => {
    setRequestedSections({});
    setNote(finding.assessorNote || "");
    setActiveSection(null);
    setShowReviewError(false);
  }, [finding.id, finding.assessorNote]);

  async function reviewSection(section: "explain" | "check" | "fix", refresh = false): Promise<boolean> {
    const succeeded = await onReviewSection(section, refresh);
    if (succeeded) {
      setRequestedSections((current) => ({ ...current, [section]: true }));
    }
    return succeeded;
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
  const activeAction = reviewActions.find((action) => action.key === activeSection);
  const activeReview = activeSection && requestedSections[activeSection]
    ? finding.reviewSections?.[activeSection]
    : undefined;
  const reviewBusy = activeSection ? sectionLoading === activeSection : false;

  async function openReview(section: "explain" | "check" | "fix") {
    setActiveSection(section);
    setShowReviewError(false);
    const alreadyRequested = Boolean(requestedSections[section] && finding.reviewSections?.[section]);
    if (!alreadyRequested) {
      const succeeded = await reviewSection(section);
      setShowReviewError(!succeeded);
    }
  }

  async function reviewAgain() {
    if (!activeSection) return;
    setShowReviewError(false);
    const succeeded = await reviewSection(activeSection, true);
    setShowReviewError(!succeeded);
  }

  if (activeSection && activeAction) {
    return <main className="finding-ai-workspace">
      <button type="button" className="secondary finding-ai-back" onClick={() => setActiveSection(null)}><ArrowLeft size={17} /> Back to Finding</button>
      <header className="finding-ai-workspace-header">
        <div className="finding-ai-title-lockup"><span className="finding-ai-mark"><Sparkles size={18} aria-hidden="true" /></span><div><div className="finding-ai-kicker">GROQ REVIEW</div><h1>Groq — {activeAction.label}</h1></div></div>
        <p className="finding-ai-guidance-label"><Sparkles size={14} aria-hidden="true" /> AI-generated guidance · review before acting</p>
        <div className="finding-ai-context"><b>{finding.title}</b><span>{severity}</span>{finding.repository && <span>{finding.repository}{finding.branch ? ` · ${finding.branch}` : ""}{finding.commit ? ` · ${finding.commit.slice(0, 12)}` : ""}</span>}</div>
      </header>

      <div className="finding-ai-workspace-body" aria-live="polite" aria-busy={reviewBusy}>
        {reviewBusy && <section className="finding-ai-loading-card" role="status"><LoaderCircle className="finding-spin" size={22} /><div><h2>Groq is preparing this review</h2><p>Using the evidence for this finding and this section.</p></div></section>}
        {!reviewBusy && showReviewError && sectionError && <section className="finding-ai-error-card" role="alert"><h2>Groq couldn’t complete this review</h2><p>{sectionError}</p></section>}
        {!reviewBusy && activeReview && <div className="finding-ai-workspace-grid">
          <section className="finding-ai-workspace-card finding-ai-summary-card"><h2>Summary</h2><p>{activeReview.summary}</p></section>
          {activeReview.steps.length > 0 && <section className="finding-ai-workspace-card"><h2>{activeSection === "check" ? "Steps to check" : activeSection === "fix" ? "Suggested steps" : "Key points"}</h2><ol className="finding-ai-response-steps">{activeReview.steps.map((step, index) => <li key={`${activeSection}-${index}`}><span>{index + 1}</span><p>{step}</p></li>)}</ol></section>}
          {activeReview.expectedResult && <section className="finding-ai-workspace-card finding-ai-response-note"><h2>What to look for</h2><p>{activeReview.expectedResult}</p></section>}
          {activeSection === "fix" && <section className="finding-ai-workspace-card"><h2>Fix proposal</h2>{activeReview.proposalStatus && <p className="finding-ai-proposal-status"><b>{activeReview.proposalStatus === "supported" ? "Evidence supported · human review still required" : activeReview.proposalStatus === "no_fix" ? "No change recommended" : "AI suggestion · unverified proposal"}</b></p>}{activeReview.filePath && <p className="finding-ai-file-reference"><span>Repository file</span><code>{activeReview.filePath}</code></p>}{activeReview.diff && <pre className="finding-ai-code"><code>{activeReview.diff}</code></pre>}{!activeReview.diff && activeReview.code && <pre className="finding-ai-code"><code>{activeReview.code}</code></pre>}</section>}
          {activeReview.unverifiedReason && <section className="finding-ai-unverified"><b>Still unverified</b><span>{activeReview.unverifiedReason}</span></section>}
          {activeReview.citations.length > 0 && <details className="finding-ai-workspace-evidence"><summary>Evidence Groq used</summary><ul>{activeReview.citations.map((citation, index) => <li key={`${activeSection}-citation-${index}`}>{citation}</li>)}</ul></details>}
        </div>}
      </div>

      <footer className="finding-ai-workspace-footer"><span>AI guidance does not change the finding or apply code.</span><div><button type="button" className="secondary" onClick={() => void reviewAgain()} disabled={reviewBusy}>{reviewBusy ? <><LoaderCircle className="finding-spin" size={15} /> Reviewing…</> : "Review again"}</button><button type="button" className="primary" onClick={() => setActiveSection(null)}>Back to Finding</button></div></footer>
    </main>;
  }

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
          return <div className="finding-groq-section" key={action.key}>
            <div className="finding-groq-action-copy"><h3>{action.label}</h3><p>{active ? "Groq response ready" : "Open a focused AI review"}</p></div>
            <button type="button" className={active ? "secondary finding-review-open" : "primary finding-review-open"} disabled={busy} onClick={() => void openReview(action.key)}>
              {busy ? <><LoaderCircle className="finding-spin" size={16} /> Asking Groq…</> : active ? "View response" : action.label}
            </button>
          </div>;
        })}</div>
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
