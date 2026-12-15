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
  fixSummary?: string;
  filePath?: string;
  code?: string;
  fixInstructions: string[];
  verificationSteps: string[];
  expectedResult?: string;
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
  excerpts: FindingExcerpt[];
  aiReview?: FindingAiReview;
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
  isReviewing = false,
  reviewError = "",
  onAskGroq,
  onDecide,
  onBack,
}: {
  finding: Finding;
  isReviewing?: boolean;
  reviewError?: string;
  onAskGroq: () => Promise<boolean>;
  onDecide?: (decision: Decision, note: string) => void;
  onBack?: () => void;
}) {
  // A saved assessment stays hidden until this user deliberately requests Groq review.
  const [requestedReview, setRequestedReview] = React.useState(false);
  const [decision, setDecision] = React.useState<Decision | "">("");
  const [note, setNote] = React.useState(finding.assessorNote || "");
  const [checked, setChecked] = React.useState<Record<number, boolean>>({});
  const reviewed = requestedReview && Boolean(finding.aiReview);

  React.useEffect(() => {
    setRequestedReview(false);
    setDecision("");
    setNote(finding.assessorNote || "");
    setChecked({});
  }, [finding.id, finding.assessorNote]);

  const headerFinding = /header|clickjack|frame-ancestors/i.test(`${finding.title} ${finding.summary}`);
  let endpoint = finding.url;
  try {
    const parsed = new URL(finding.url);
    endpoint = `${parsed.pathname}${parsed.search}` || "/";
  } catch {
    endpoint = finding.url || "/";
  }
  const selfCheckSteps = headerFinding
    ? [
      `Open ${finding.url} in Chrome.`,
      "Press F12, then select Network.",
      `Reload the page and select the document request for ${endpoint}.`,
      "Open Response Headers. Check for X-Frame-Options (DENY or SAMEORIGIN), or Content-Security-Policy containing frame-ancestors.",
    ]
    : [
      `Open ${finding.url} in Chrome.`,
      "Press F12, then select Network.",
      `Reload the page and select the request for ${endpoint}.`,
      "Review the request, response, and Console message against the finding summary below. If the behavior is not reproducible, record that before deciding.",
    ];

  async function askGroq() {
    setRequestedReview(false);
    const succeeded = await onAskGroq();
    if (succeeded) setRequestedReview(true);
  }

  function saveDecision() {
    if (decision) onDecide?.(decision, note);
  }

  const severity = finding.severity === "informational" ? "Informational" : finding.severity[0].toUpperCase() + finding.severity.slice(1);
  const repoMatched = /matched|partial/i.test(finding.repositoryStatus || "");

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
        <h3>How to check this yourself</h3>
        <ol className="finding-detail-steps">
          {selfCheckSteps.map((step, index) => <li key={index}><span>{index + 1}</span>{step}</li>)}
        </ol>
      </section>

      {finding.excerpts.length > 0 && <details className="finding-detail-evidence">
        <summary>Repository evidence <span>{finding.excerpts.length} excerpts</span></summary>
        <ol>{finding.excerpts.slice(0, 3).map((excerpt, index) => <li key={`${excerpt.path}-${index}`}>
          <b>{excerpt.path}:{excerpt.lineRange}</b>
          <pre>{excerpt.snippet}</pre>
        </li>)}</ol>
      </details>}

      <section className="finding-detail-ai" aria-live="polite">
        {!reviewed ? <>
          <div><h2>AI review</h2><p>Groq has not reviewed this finding in this view. Ask for a report-specific explanation and proposed fix.</p></div>
          <button type="button" className="primary" disabled={isReviewing} onClick={() => void askGroq()}>
            {isReviewing ? <><LoaderCircle className="finding-spin" size={16} /> Asking Groq…</> : <><Sparkles size={16} /> Ask Groq to review</>}
          </button>
          {reviewError && <p className="finding-detail-error" role="alert">{reviewError}</p>}
        </> : <>
          <div className="finding-detail-ai-heading"><Sparkles size={17} /><div><h2>Groq review</h2><p>AI-generated assessment · review before changing anything</p></div></div>
          <section><h3>What Groq found</h3><p>{finding.aiReview!.explanation}</p>{finding.aiReview!.whyItMatters && <p>{finding.aiReview!.whyItMatters}</p>}</section>
          <section><h3>Suggested fix · {finding.aiReview!.fixStatus}</h3>
            {finding.aiReview!.fixSummary && <p>{finding.aiReview!.fixSummary}</p>}
            {finding.aiReview!.filePath && <p><b>File:</b> <code>{finding.aiReview!.filePath}</code></p>}
            {finding.aiReview!.fixInstructions.length > 0 && <ol className="finding-detail-steps">{finding.aiReview!.fixInstructions.map((step, index) => <li key={index}><span>{index + 1}</span>{step}</li>)}</ol>}
            {finding.aiReview!.code && <pre className="finding-detail-code">{finding.aiReview!.code}</pre>}
          </section>
          <section><h3>Human check before you decide</h3>
            {finding.aiReview!.verificationSteps.length > 0
              ? <ol className="finding-detail-steps">{finding.aiReview!.verificationSteps.map((step, index) => <li key={index}><span>{index + 1}</span>{step}</li>)}</ol>
              : <p>Use the browser check above, then have a maintainer review any proposed code change before applying it.</p>}
            {finding.aiReview!.expectedResult && <p><b>Expected result:</b> {finding.aiReview!.expectedResult}</p>}
            <ul className="finding-review-checklist">
              {["Check that the repository and file match the finding.", "Ask a maintainer to review the change before applying it.", "Recheck the affected page after an approved change."].map((step, index) => <li key={index}>
                <input type="checkbox" checked={Boolean(checked[index])} onChange={(event) => setChecked((current) => ({ ...current, [index]: event.target.checked }))} />{step}
              </li>)}
            </ul>
          </section>
        </>}
      </section>

      {onDecide && <aside className="finding-detail-decision">
        <h2>Your review decision</h2>
        <label htmlFor={`finding-decision-${finding.id}`}>Decision</label>
        <select id={`finding-decision-${finding.id}`} value={decision} onChange={(event) => setDecision(event.target.value as Decision | "")}>
          <option value="">Choose a decision</option>
          {(Object.keys(decisionLabels) as Decision[]).map((value) => <option key={value} value={value}>{decisionLabels[value]}</option>)}
        </select>
        <label htmlFor={`finding-note-${finding.id}`}>What did you check?</label>
        <textarea id={`finding-note-${finding.id}`} value={note} onChange={(event) => setNote(event.target.value)} placeholder="Write a short note about what you verified." rows={3} />
        <button type="button" className="primary" disabled={!decision} onClick={saveDecision}><Check size={16} /> Save decision</button>
      </aside>}
    </div>
  );
}
