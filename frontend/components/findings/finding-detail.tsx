"use client";

import * as React from "react";
import { createPortal } from "react-dom";
import { ArrowLeft, Check, ChevronLeft, Copy, LoaderCircle, Sparkles, X } from "lucide-react";
import { CopyableCode } from "../copyable-code";
import { aiConfidenceExplanation } from "@/lib/finding-confidence";
import { InlineGuidance } from "@/components/scans/inline-guidance";
import type { ScanAiReport } from "@/lib/scan-results";
import type { Severity } from "@/lib/assessment-stats";

export type Decision = "confirmed" | "false_positive" | "accepted_risk" | "needs_info";

export type FindingExcerpt = {
  path: string;
  lineRange: string;
  snippet: string;
  explanation?: string;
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
  severity: Severity;
  status: "to_review" | "solved" | Decision;
  url: string;
  summary: string;
  evidence?: string;
  scannerConfidence?: string;
  aiConfidence?: {percent:number;reason:string;provider?:string;model?:string;generated_at?:string;shared_observations?:number};
  aiConfidenceStatus?: string;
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

const decisionLabels: Record<Decision | "solved", string> = {
  solved: "Verified fix",
  confirmed: "Confirmed",
  false_positive: "False positive",
  accepted_risk: "Accepted risk",
  needs_info: "Needs more information",
};

function cleanAiText(text: string) {
  return text.replaceAll("—", ",").replaceAll("--", ",");
}

export function FindingDetail({
  finding,
  onReviewSection,
  sectionLoading = "",
  sectionError = "",
  onDecide,
  lifecycleActions,
  reportExport,
  onBack,
  onScanAnalysis,
  scanAi,
}: {
  finding: Finding;
  onReviewSection: (section: "explain" | "check" | "fix", refresh: boolean) => Promise<boolean>;
  sectionLoading?: string;
  sectionError?: string;
  lifecycleActions?: React.ReactNode;
  reportExport?: (saving:boolean) => React.ReactNode;
  onDecide?: (decision: Decision, note: string) => Promise<boolean> | void;
  onBack?: () => void;
  onScanAnalysis?: () => void;
  scanAi?: ScanAiReport | null;
}) {
  // A saved assessment stays hidden until this user deliberately requests Groq review.
  const [requestedSections, setRequestedSections] = React.useState<Record<string, boolean>>({});
  const [note, setNote] = React.useState(finding.assessorNote || "");
  const [activeSection, setActiveSection] = React.useState<"explain" | "check" | "fix" | null>(null);
  const [showReviewError, setShowReviewError] = React.useState(false);
  const [copiedExcerpt, setCopiedExcerpt] = React.useState("");
  const [portalRoot, setPortalRoot] = React.useState<HTMLElement | null>(null);
  const modalRef = React.useRef<HTMLElement>(null);
  const modalCloseRef = React.useRef<HTMLButtonElement>(null);
  const reviewTriggerRef = React.useRef<HTMLButtonElement>(null);

  function dismissReview() {
    setActiveSection(null);
    requestAnimationFrame(() => reviewTriggerRef.current?.focus());
  }
  React.useEffect(() => {
    setPortalRoot(document.body);
  }, []);
  React.useEffect(() => {
    setRequestedSections({});
    setNote(finding.assessorNote || "");
    setActiveSection(null);
    setShowReviewError(false);
  }, [finding.id, finding.assessorNote]);

  React.useEffect(() => {
    if (!activeSection) return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        dismissReview();
        return;
      }
      if (event.key !== "Tab") return;
      const focusable = modalRef.current?.querySelectorAll<HTMLElement>('button:not(:disabled), a[href], [tabindex]:not([tabindex="-1"])');
      if (!focusable?.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    modalCloseRef.current?.focus();
    return () => {
      document.body.style.overflow = previousOverflow;
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [activeSection]);

  async function reviewSection(section: "explain" | "check" | "fix", refresh = false): Promise<boolean> {
    const succeeded = await onReviewSection(section, refresh);
    if (succeeded) {
      setRequestedSections((current) => ({ ...current, [section]: true }));
    }
    return succeeded;
  }

  const [saving, setSaving] = React.useState(false);
  const [decisionError, setDecisionError] = React.useState("");
  const noteRef = React.useRef<HTMLTextAreaElement>(null);
  React.useEffect(()=>{noteRef.current?.focus({preventScroll:true});},[finding.id]);
  async function saveDecision(value: Decision) {
    if(saving)return;
    setSaving(true);setDecisionError("");
    try { const saved=await onDecide?.(value,note);if(saved===false)setDecisionError("Decision was not saved. Your note is kept; try again."); }
    catch { setDecisionError("Decision was not saved. Your note is kept; try again."); }
    finally { setSaving(false); }
  }

  async function copyExcerpt(path: string, snippet: string) {
    try {
      await navigator.clipboard.writeText(snippet);
      setCopiedExcerpt(path);
      window.setTimeout(() => setCopiedExcerpt((current) => current === path ? "" : current), 1800);
    } catch {
      setCopiedExcerpt("");
    }
  }

  function githubExcerptUrl(path: string, lineRange: string) {
    const match = finding.repository?.match(/^([^/]+)\/([^/]+)$/);
    const range = lineRange.match(/(\d+)\s*[-–]\s*(\d+)/);
    if (!match || !finding.commit || !range) return "";
    const [, owner, repository] = match;
    const encodedPath = path.split("/").map(encodeURIComponent).join("/");
    return `https://github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repository)}/blob/${encodeURIComponent(finding.commit)}/${encodedPath}#L${range[1]}-L${range[2]}`;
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

  async function openReview(section: "explain" | "check" | "fix", trigger: HTMLButtonElement) {
    reviewTriggerRef.current = trigger;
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

  return (
    <div className="finding-detail-component panel">
      <button type="button" className="secondary finding-detail-back" onClick={onBack}>
        <ChevronLeft size={17} /> Back to findings queue
      </button>

      <header className="finding-detail-header">
        <div className="finding-detail-title-group">
          <div className="eyebrow">FINDING</div>
          <h1>{finding.title}</h1>
          <div className="finding-detail-meta">
            <span className="finding-detail-chip" title={aiConfidenceExplanation}><Sparkles size={13} aria-hidden="true"/>{finding.aiConfidence?`${finding.aiConfidence.percent}% AI estimate`:`AI confidence: ${["failed","partial","unavailable"].includes(finding.aiConfidenceStatus||"")?"Unavailable":"Pending"}`}</span>
            <span className={`finding-detail-chip severity-${finding.severity}`}>{severity}</span>
            <span className="finding-detail-chip">{finding.status === "to_review" ? "To review" : decisionLabels[finding.status]}</span>
            {finding.repository && <span className={`finding-detail-chip ${repoMatched ? "repo-matched" : "repo-unverified"}`}>{repoMatched ? "Repository matched" : "Repository unverified"}</span>}
          </div>
          {(finding.repository || finding.branch || finding.commit) && <p className="finding-detail-repo">
            {finding.repository || "Target repository"}{finding.branch ? ` · ${finding.branch}` : ""}{finding.commit ? ` · ${finding.commit.slice(0, 12)}` : ""}
          </p>}
        </div>
        {finding.aiConfidence&&<div className="finding-confidence-explanation"><p><Sparkles size={14} aria-hidden="true"/><b>AI confidence: {finding.aiConfidence.percent}%</b> · estimated by {finding.aiConfidence.provider||"AI"}{finding.aiConfidence.model?` / ${finding.aiConfidence.model}`:""}</p><p>{finding.aiConfidence.reason}</p><small>{aiConfidenceExplanation} {finding.aiConfidence.shared_observations&&finding.aiConfidence.shared_observations>1?`This supplied evidence profile is shared by ${finding.aiConfidence.shared_observations} observations.`:""} Scanner confidence: {finding.scannerConfidence||"Not reported"}.</small></div>}
      </header>
      <div className="finding-review-workspace">
      {onDecide && <aside className="finding-detail-decision">
        <h2>Your review decision</h2><p className="review-save-hint">Confirm verifies the finding. A verified fix requires recorded implementation and a passed human retest.</p>
        <label htmlFor={`finding-note-${finding.id}`}>What did you check?</label>
        <textarea ref={noteRef} id={`finding-note-${finding.id}`} value={note} onChange={(event) => setNote(event.target.value)} placeholder="Write a short note about what you verified." rows={3} />
        <div className="finding-detail-decision-actions">
          <button type="button" className="primary" disabled={saving} onClick={() => void saveDecision("confirmed")}><Check size={16} />{saving?"Saving…":"Confirm"}</button>
          <button type="button" className="secondary" disabled={saving} onClick={() => void saveDecision("false_positive")}>False positive</button>
        </div>
        {reportExport && <div>{reportExport(saving)}<small className="review-report-note">Exports the latest saved decisions for this assessment.</small></div>}
        {lifecycleActions && <div className="finding-lifecycle-actions">Follow-up actions {lifecycleActions}</div>}
        {decisionError&&<p role="alert">{decisionError}</p>}
      </aside>}
      <div className="finding-review-evidence">
      <section className="finding-detail-section">
        <h2>Finding summary</h2>
        <p>{finding.summary || "The uploaded ZAP report did not include a description for this finding."}</p>
        <p>Read the consolidated scan AI analysis for priorities and next steps, then review the recorded evidence before making an assessor decision.</p>
      </section>

      <section className="finding-observed-evidence"><h2>Recorded scanner evidence</h2><p>{finding.url}</p>{finding.evidence?<CopyableCode label="Scanner output" code={finding.evidence} recorded/>:<p>No additional raw evidence was supplied by the scanner. Verify the URL and recorded observation before deciding.</p>}</section>
      {finding.excerpts.length > 0 && <details className="finding-detail-evidence">
        <summary>Repository evidence <span>{finding.excerpts.length} excerpts</span></summary>
        <ol className="finding-evidence-list">{finding.excerpts.slice(0, 3).map((excerpt, index) => {
          const githubUrl = githubExcerptUrl(excerpt.path, excerpt.lineRange);
          return <li className="finding-evidence-item" key={`${excerpt.path}-${index}`}>
            <div className="finding-evidence-explanation"><span className="finding-evidence-number">{index + 1}</span><p>{excerpt.explanation ? cleanAiText(excerpt.explanation) : "No excerpt-specific explanation is available yet. Read the scan AI analysis for additional context."}</p></div>
            <div className="finding-evidence-code-card">
              <header><div>{githubUrl ? <a href={githubUrl} target="_blank" rel="noopener noreferrer">{excerpt.path}:{excerpt.lineRange}</a> : <span>{excerpt.path}:{excerpt.lineRange}</span>}</div><button type="button" className="finding-evidence-copy" aria-live="polite" aria-label={copiedExcerpt === excerpt.path ? "Copied excerpt" : "Copy source excerpt"} onClick={() => void copyExcerpt(excerpt.path, excerpt.snippet)}>{copiedExcerpt === excerpt.path ? <><Check size={15} /> Copied</> : <><Copy size={15} /> Copy</>}</button></header>
              <pre>{excerpt.snippet}</pre>
            </div>
          </li>;
        })}</ol>
      </details>}
      {finding.excerpts.length === 0 && finding.repositoryNote && <p className="finding-detail-repo-note">{finding.repositoryNote}</p>}

      {onScanAnalysis ? <section className="finding-detail-ai"><h2>Automatic AI guidance</h2><InlineGuidance report={scanAi} title={finding.title} /></section> : <section className="finding-detail-ai" aria-live="polite">
        <div className="finding-detail-ai-heading"><Sparkles size={17} /><div><h2>Groq review</h2><p>Choose a focused review. Each request uses only the evidence that section needs.</p></div></div>
        <div className="finding-groq-actions">{reviewActions.map((action) => {
          const active = requestedSections[action.key] ? finding.reviewSections?.[action.key] : undefined;
          const busy = sectionLoading === action.key;
          return <div className="finding-groq-section" key={action.key}>
            <div className="finding-groq-action-copy"><h3>{action.label}</h3><p>{active ? "Groq response ready" : "Open a focused AI review"}</p></div>
            <button type="button" className={active ? "secondary finding-review-open" : "primary finding-review-open"} disabled={busy} onClick={(event) => void openReview(action.key, event.currentTarget)}>
              {busy ? <><LoaderCircle className="finding-spin" size={16} /> Asking Groq…</> : active ? "View response" : action.label}
            </button>
          </div>;
        })}</div>
      </section>}

      {portalRoot && activeSection && activeAction && createPortal(<div className="finding-ai-modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) dismissReview(); }}>
        <section ref={modalRef} className="finding-ai-modal" role="dialog" aria-modal="true" aria-labelledby="finding-ai-modal-title" aria-busy={reviewBusy}>
          <header className="finding-ai-modal-header">
            <div className="finding-ai-modal-heading"><div className="finding-ai-kicker">GROQ REVIEW</div><h2 id="finding-ai-modal-title">{finding.title}</h2><p className="finding-ai-modal-section-name">{activeAction.label}</p><p className="finding-ai-guidance-label"><Sparkles size={14} aria-hidden="true" /> AI-generated guidance, review before acting</p></div>
            <span className={`finding-ai-modal-status severity-${finding.severity}`}>{severity}<span aria-hidden="true"> · </span>{finding.status === "to_review" ? "To review" : decisionLabels[finding.status]}</span>
            <button ref={modalCloseRef} type="button" className="finding-ai-modal-close" aria-label="Close Groq review" onClick={dismissReview}><X size={19} /></button>
          </header>

          <div className="finding-ai-modal-content" aria-live="polite">
            {reviewBusy && <div className="finding-ai-loading-card" role="status"><LoaderCircle className="finding-spin" size={22} /><div><h2>Groq is preparing this review</h2><p>Using the evidence for this finding and this section.</p></div></div>}
            {!reviewBusy && showReviewError && sectionError && <div className="finding-ai-error-card" role="alert"><h2>Groq could not complete this review</h2><p>{cleanAiText(sectionError)}</p></div>}
            {!reviewBusy && activeReview && <div className="finding-ai-modal-cards">
              <section className="finding-ai-modal-card finding-ai-summary-card"><h3>Summary</h3><p>{cleanAiText(activeReview.summary)}</p></section>
              {activeReview.steps.length > 0 && <section className="finding-ai-modal-card"><h3>{activeSection === "check" ? "Steps to check" : activeSection === "fix" ? "Suggested steps" : "Key points"}</h3><ol className="finding-ai-response-steps">{activeReview.steps.map((step, index) => <li key={`${activeSection}-${index}`}><span>{index + 1}</span><p>{cleanAiText(step)}</p></li>)}</ol></section>}
              {activeReview.expectedResult && <section className="finding-ai-modal-card finding-ai-response-note"><h3>What to look for</h3><p>{cleanAiText(activeReview.expectedResult)}</p></section>}
              {activeSection === "fix" && <section className="finding-ai-modal-card"><h3>Fix proposal</h3>{activeReview.proposalStatus && <p className="finding-ai-proposal-status"><b>{activeReview.proposalStatus === "supported" ? "Evidence supported, human review still required" : activeReview.proposalStatus === "no_fix" ? "No change recommended" : "AI suggestion, unverified proposal"}</b></p>}{activeReview.filePath && <p className="finding-ai-file-reference"><span>Repository file</span><code>{activeReview.filePath}</code></p>}{activeReview.diff && <pre className="finding-ai-code"><code>{activeReview.diff}</code></pre>}{!activeReview.diff && activeReview.code && <pre className="finding-ai-code"><code>{activeReview.code}</code></pre>}</section>}
              {activeReview.unverifiedReason && <section className="finding-ai-unverified"><b>Still unverified</b><span>{cleanAiText(activeReview.unverifiedReason)}</span></section>}
              {activeReview.citations.length > 0 && <details className="finding-ai-modal-evidence"><summary>Evidence Groq used</summary><ul>{activeReview.citations.map((citation, index) => <li key={`${activeSection}-citation-${index}`}>{cleanAiText(citation)}</li>)}</ul></details>}
            </div>}
          </div>

          <footer className="finding-ai-modal-footer"><span>AI guidance does not change the finding or apply code.</span><div><button type="button" className="secondary" onClick={() => void reviewAgain()} disabled={reviewBusy}>{reviewBusy ? <><LoaderCircle className="finding-spin" size={15} /> Reviewing…</> : "Review again"}</button><button type="button" className="primary" onClick={dismissReview}>Close</button></div></footer>
        </section>
      </div>, portalRoot)}


      </div></div>
    </div>
  );
}
