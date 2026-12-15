"use client";

import { type ReactNode, useEffect, useRef, useState } from "react";
import { Logo } from "./components/Logo";
import { GridBackground } from "./components/GridBackground";
import { Button } from "./components/ui/button";
import { InputGroup, InputGroupAddon, InputGroupInput } from "./components/ui/input-group";
import { Kbd } from "./components/ui/kbd";
import {
  Activity as IconActivity,
  ClipboardList as IconClipboardList,
  TriangleAlert as IconAlertTriangle,
  ArrowLeft as IconArrowLeft,
  BrainCircuit as IconBrain,
  ChevronRight as IconChevronRight,
  CircleCheck as IconCircleCheck,
  ChevronLeft as IconChevronLeft,
  Database as IconDatabase,
  FileText as IconFileText,
  EllipsisVertical as IconMore,
  ListFilter as IconFilter,
  Globe as IconGlobe,
  LayoutDashboard as IconLayoutDashboard,
  ListTodo as IconListDetails,
  LockKeyhole as IconLock,
  LogOut as IconLogout,
  Menu as IconMenu2,
  Plus as IconPlus,
  Radar as IconRadar,
  RefreshCw as IconRefresh,
  Search as IconSearch,
  Settings as IconSettings,
  Upload as IconUpload,
  Users as IconUsers,
  X as IconX,
} from "lucide-react";
import { IconBrandGithub } from "@tabler/icons-react";

const API = "/backend";
const DEMO_MODE = process.env.NEXT_PUBLIC_DEMO_MODE === "true";
const FINDING_PRIORITY_STORAGE_PREFIX = "pentest-workbench-finding-priority-v1:";
const DEMO_STORAGE_KEY = "web-assessment-workbench-demo-v1";
const severityChipClass = (severity: string) => {
  const value = severity.toLowerCase();
  if (value === "critical" || value === "critical-high") return "chip chip-critical";
  if (value === "high") return "chip chip-high";
  if (value === "medium") return "chip chip-medium";
  if (value === "low") return "chip chip-low";
  return "chip chip-info";
};
const displaySeverityLabel = (severity: string) => severity.toLowerCase() === "info" ? "Informational" : severity.charAt(0).toUpperCase() + severity.slice(1);

const THEME_STORAGE_KEY = "web-assessment-theme";
const SETUP_DONE_SESSION_KEY = "web-assessment-first-run-complete-v1";
const SETUP_STEP_SESSION_KEY = "web-assessment-first-run-step-v1";
type ThemePreference = "light" | "dark" | "system";

async function apiFetch(input: RequestInfo | URL, init: RequestInit = {}) {
  const response = await fetch(input, { ...init, credentials: "same-origin" });
  if (response.status === 401 && typeof window !== "undefined") window.dispatchEvent(new Event("assessment-session-expired"));
  return response;
}

function aiAnalysisRequestOptions(): RequestInit {
  return { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" };
}

const nav = [
  { label: "Dashboard", name: "Overview", icon: IconLayoutDashboard },
  { label: "Assessments", name: "Reports", icon: IconListDetails },
  { label: "Vulnerability Findings", name: "Findings", icon: IconAlertTriangle },
  { label: "AI Review", name: "AI review", icon: IconBrain },
  { label: "Pentest activity", name: "Pentest activity", icon: IconClipboardList },
  { label: "Settings", name: "Settings", icon: IconSettings },
];

type Service = { status: string; detail: string };
type Health = { services: Record<string, Service> };
type GithubConnection = { status: "not_connected" | "connected" | "unverified"; repository_status?: string; github_login?: string; repository_identity?: string; branch?: string; commit_sha?: string; detail?: string };
type RegisteredTarget = {
  id: string;
  name: string;
  url: string;
  application_description: string;
  owner_contact: string;
  in_scope: string[];
  out_of_scope: string[];
  repository_identity?: string;
  repository_branch?: string;
  approved_domains?: string[];
  testing_boundaries?: string[];
};
type RepositoryContext = {
  status: string;
  context_status?: string;
  repository_status?: string;
  repository_identity?: string;
  branch?: string;
  commit_sha?: string;
  route?: string;
  files?: { path: string; start_line?: number; end_line?: number; line_range?: string; snippet?: string; lines: string[]; truncated: boolean }[];
  static_artifact?: boolean;
  deployment_environment?: string;
  context_budget?: Record<string, number | boolean>;
  error?: string;
  scan_timestamp?: string;
};
type Finding = {
  id: string;
  scan_id: string;
  uploaded_by_email?: string;
  uploaded_by_surname?: string;
  title: string;
  url: string;
  category: string;
  scanner_severity: string;
  risk_level?: string;
  description: string;
  remediation: string;
  evidence: string;
  classification: Record<string, unknown>;
  verification: string;
  created_at?: string;
  severity_override?: string | null;
  fix_implemented_at?: string | null;
  assessor_severity: string | null;
  assessor_comment: string;
  verified_at?: string | null;
  duplicate_fingerprint?: string;
  duplicate_uploaders?: string[];
  duplicate_count?: number;
  repository_status?: string;
  repository_context_status?: string;
  repository_commit?: string;
  repository_branch?: string;
  repository_identity?: string;
  repository_context?: RepositoryContext | null;
  security_category?: string;
  human_difficulty?: string;
  estimated_fix_minutes?: number | null;
  lifecycle_status?: string;
  verified_by_surname?: string | null;
  retest_status?: string;
  retested_at?: string | null;
  retest_notes?: string;
  ai_analysis?: {
    provider: string;
    model: string;
    analyzed_at: string;
    result: {
      explanation: string;
      why_it_matters: string;
      possible_impact: string;
      suggested_severity: string;
      reasoning: string;
      validation_steps: string[];
      remediation: string;
      cwe: string | null;
      owasp_category: string | null;
      evidence_assessment?: string;
      evidence_reasoning?: string;
      verification_step?: string;
      evidence_sources?: string[];
      affected_parameters?: string[];
      fix_status?: "NOT_VERIFIED" | "UNVERIFIED" | "NO_FIX";
      exact_file_path?: string;
      copy_paste_code?: string;
      attack_path?: string;
      proposed_diff?: string;
      investigation_steps?: AiActionStep[];
      fix_steps?: AiActionStep[];
      verification_steps?: AiActionStep[];
      requires_active_test?: boolean;
      active_test_note?: string;
      root_cause?: { summary: string; evidence: string[] };
      primary_recommendation?: { summary: string; file_path: string; code: string; steps: string[] };
      alternatives?: { option: string; trade_offs: string; steps: string[] }[];
      verification?: { steps: string[]; expected_result: string; status: string };
      limitations?: string[];
      human_difficulty?: string;
      estimated_fix_minutes?: number;
      security_category?: string;
      repository_confidence?: string;
      detection_confidence?: string;
      root_cause_confidence?: string;
      remediation_confidence?: string;
    };
    notice: string;
  } | null;
};
type FindingActionMeta = { task?: string; snoozed_until?: string };
type FindingActionDialog = { findingId: string; action: string; value: string; notes: string };
type FindingPriority = {
  finding_id: string;
  rank: number;
  priority: string;
  estimated_minutes: number;
  rationale: string;
  safe_first_check: string;
};
type AiActionStep = {
  tool: string;
  where: string;
  fix_area?: "website_code" | "hosting_settings" | "backend" | "database" | "server" | "scan_evidence" | "unknown";
  responsible_person?: string;
  steps: string[];
  expected_result: string;
  example?: string;
};
type Scan = {
  id: string;
  target_id: string;
  source: string;
  status: string;
  created_at: string;
  findings_count: number;
  discovered_endpoints: string[];
  uploaded_by_email?: string;
  uploaded_by_surname?: string;
  pentest_completed_by_email?: string | null;
  pentest_completed_by_surname?: string | null;
  pentest_completed_at?: string | null;
  configuration?: Record<string, unknown>;
};
type ActivityEvent = {
  id: string; user_email: string; user_surname: string; action: string;
  scan_id: string | null; finding_id: string | null; finding_title: string;
  target_name: string; target_url: string; details: Record<string, unknown>; created_at: string | null;
};
type DemoState = { targets: RegisteredTarget[]; findings: Finding[]; scans: Scan[] };
type AssessmentStatus = "Processing" | "Needs Review" | "Completed" | "Failed";

function loadDemoState(): DemoState {
  try {
    const value = localStorage.getItem(DEMO_STORAGE_KEY);
    if (value) return JSON.parse(value) as DemoState;
  } catch {
    // Use an empty workspace when browser storage is unavailable or malformed.
  }
  return { targets: [], findings: [], scans: [] };
}

function saveDemoState(next: Partial<DemoState>) {
  const current = loadDemoState();
  localStorage.setItem(DEMO_STORAGE_KEY, JSON.stringify({ ...current, ...next }));
}

function endpointPath(value: string) {
  try {
    return new URL(value).pathname.replace(/\/+$/, "") || "/";
  } catch {
    return value;
  }
}

function plainText(value: string) {
  return value
    .replace(/<[^>]*>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\s+/g, " ")
    .trim();
}

async function readApiJson(response: Response) {
  if (!response.headers.get("content-type")?.includes("application/json")) {
    throw new Error("The backend is not connected to this preview yet.");
  }
  return response.json();
}

function severityRank(value: string) {
  return value.toLowerCase() === "critical" || value.toLowerCase() === "high";
}

function vulnerabilityKey(value: string) {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

function estimatedDifficulty(finding: Finding) {
  return finding.human_difficulty ?? finding.ai_analysis?.result?.human_difficulty ?? "UNVERIFIED";
}

function formatEffort(seconds: number) {
  const minutes = Math.max(0, Math.floor(seconds / 60));
  if (minutes < 1) return seconds > 0 ? "Under 1 min" : "0 min";
  const hours = Math.floor(minutes / 60);
  return hours ? `${hours}h ${minutes % 60}m` : `${minutes} min`;
}

function FilterDropdown({
  label,
  value,
  options,
  onChange,
  icon,
}: {
  label: string;
  value: string;
  options: { label: string; value: string }[];
  onChange: (value: string) => void;
  icon?: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const optionRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const filteredOptions = options.filter((option) => option.label.toLowerCase().includes(query.trim().toLowerCase()));
  const selectedIndex = Math.max(0, filteredOptions.findIndex((option) => option.value === value));

  useEffect(() => {
    if (open) searchRef.current?.focus();
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const closeOutside = (event: PointerEvent) => {
      if (!rootRef.current?.contains(event.target as Node)) { setOpen(false); setQuery(""); }
    };
    document.addEventListener("pointerdown", closeOutside);
    return () => document.removeEventListener("pointerdown", closeOutside);
  }, [open]);

  const moveFocus = (index: number) => optionRefs.current[(index + filteredOptions.length) % filteredOptions.length]?.focus();

  return <div className="filter-dropdown" ref={rootRef}>
    {icon && <span className="filter-dropdown-icon" aria-hidden="true">{icon}</span>}
    <button ref={triggerRef} type="button" className="filter-dropdown-trigger" aria-label={label} aria-haspopup="listbox" aria-expanded={open} onClick={() => { setQuery(""); setOpen((shown) => !shown); }} onKeyDown={(event) => {
      if (event.key === "ArrowDown" || event.key === "ArrowUp") { event.preventDefault(); setQuery(""); setOpen(true); }
    }}>
      <span>{options.find((option) => option.value === value)?.label ?? value}</span><span className={`filter-dropdown-chevron${open ? " open" : ""}`} aria-hidden="true" />
    </button>
    {open && <div className="filter-dropdown-menu">
      <label className="filter-dropdown-search"><IconSearch size={15} aria-hidden="true" /><input ref={searchRef} type="search" role="combobox" aria-label={`Search ${label.toLowerCase()}`} aria-expanded="true" aria-controls={`filter-options-${label.replaceAll(/[^a-z0-9]/gi, "-")}`} aria-autocomplete="list" placeholder={`Search ${label.toLowerCase()}...`} value={query} onChange={(event) => setQuery(event.target.value)} onKeyDown={(event) => {
        if (event.key === "ArrowDown" && filteredOptions.length) { event.preventDefault(); moveFocus(0); }
        else if (event.key === "ArrowUp" && filteredOptions.length) { event.preventDefault(); moveFocus(filteredOptions.length - 1); }
        else if (event.key === "Escape") { event.preventDefault(); setOpen(false); setQuery(""); triggerRef.current?.focus(); }
        else if (event.key === "Enter" && filteredOptions.length) { event.preventDefault(); onChange(filteredOptions[selectedIndex]?.value ?? filteredOptions[0].value); setOpen(false); setQuery(""); triggerRef.current?.focus(); }
      }} /></label>
      <div id={`filter-options-${label.replaceAll(/[^a-z0-9]/gi, "-")}`} role="listbox" aria-label={label}>
      {filteredOptions.length ? filteredOptions.map((option, index) => <button
        key={option.value}
        ref={(node) => { optionRefs.current[index] = node; }}
        type="button"
        role="option"
        aria-selected={value === option.value}
        tabIndex={-1}
        className={`filter-dropdown-option${value === option.value ? " selected" : ""}`}
        onClick={() => { onChange(option.value); setOpen(false); setQuery(""); triggerRef.current?.focus(); }}
        onKeyDown={(event) => {
          if (event.key === "Escape") { event.preventDefault(); setOpen(false); setQuery(""); triggerRef.current?.focus(); }
          else if (event.key === "ArrowDown") { event.preventDefault(); moveFocus(index + 1); }
          else if (event.key === "ArrowUp") { event.preventDefault(); moveFocus(index - 1); }
          else if (event.key === "Home") { event.preventDefault(); moveFocus(0); }
          else if (event.key === "End") { event.preventDefault(); moveFocus(filteredOptions.length - 1); }
          else if (event.key === " " || event.key === "Enter") { event.preventDefault(); onChange(option.value); setOpen(false); setQuery(""); triggerRef.current?.focus(); }
        }}
      >{option.label}{value === option.value && <span aria-hidden="true">✓</span>}</button>) : <div className="filter-dropdown-empty">No options found.</div>}
      </div>
    </div>}
  </div>;
}

function CompactDisclosure({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return <section className={`compact-disclosure${open ? " open" : ""}`}>
    <button type="button" className="compact-disclosure-trigger" aria-expanded={open} onClick={() => setOpen((value) => !value)}>
      <span><b>{title}</b>{hint && <small>{hint}</small>}</span>
      <IconChevronRight className={open ? "rotated" : ""} size={17} aria-hidden="true" />
    </button>
    {open && <div className="compact-disclosure-content">{children}</div>}
  </section>;
}

function UnifiedDiff({ text }: { text: string }) {
  let oldLine = 0;
  let newLine = 0;
  return <pre>{text.split("\n").map((line, index) => {
    const hunk = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunk) { oldLine = Number(hunk[1]); newLine = Number(hunk[2]); }
    let oldNumber = "";
    let newNumber = "";
    if (hunk) { oldNumber = "…"; newNumber = "…"; }
    else if (line.startsWith("+") && !line.startsWith("+++")) { newNumber = String(newLine++); }
    else if (line.startsWith("-") && !line.startsWith("---")) { oldNumber = String(oldLine++); }
    else if (!line.startsWith("\\")) { oldNumber = String(oldLine++); newNumber = String(newLine++); }
    const className = line.startsWith("+") && !line.startsWith("+++") ? "added" : line.startsWith("-") && !line.startsWith("---") ? "removed" : hunk ? "hunk" : "";
    return <span className={className} key={index}><i>{oldNumber}</i><i>{newNumber}</i><code>{line || " "}</code></span>;
  })}</pre>;
}

export default function Home() {
  const [authLoading, setAuthLoading] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [authConfigured, setAuthConfigured] = useState(true);
  const [loginError, setLoginError] = useState("");
  const [section, setSection] = useState("Dashboard");
  const [health, setHealth] = useState<Health | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [formMode, setFormMode] = useState<"target" | "assessment">("target");
  const [assessmentTargetId, setAssessmentTargetId] = useState("new");
  const [assessmentFile, setAssessmentFile] = useState<File | null>(null);
  const [processingScanId, setProcessingScanId] = useState("");
  const [processingTargetName, setProcessingTargetName] = useState("");
  const [processingFindingCount, setProcessingFindingCount] = useState(0);
  const [processingPhase, setProcessingPhase] = useState<"upload" | "analysis" | "complete">("upload");
  const [processingDataReady, setProcessingDataReady] = useState(false);
  const [mobileNav, setMobileNav] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [noticeError, setNoticeError] = useState(false);
  const [registered, setRegistered] = useState<RegisteredTarget | null>(null);
  const [targets, setTargets] = useState<RegisteredTarget[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [activities, setActivities] = useState<ActivityEvent[]>([]);
  const [activityNow, setActivityNow] = useState(Date.now());
  const [activityActionBusy, setActivityActionBusy] = useState("");
  const [activityPage, setActivityPage] = useState(1);
  const [activityPageSize, setActivityPageSize] = useState(10);
  const [userSurname, setUserSurname] = useState("");
  const [userEmail, setUserEmail] = useState("");
  const [findingPathFilter, setFindingPathFilter] = useState("");
  const [findingScanFilter, setFindingScanFilter] = useState("");
  const [findingSearch, setFindingSearch] = useState("");
  const [findingSeverityFilter, setFindingSeverityFilter] = useState("Any risk level");
  const [findingReviewFilter, setFindingReviewFilter] = useState("Any status");
  const [findingPage, setFindingPage] = useState(1);
  const [findingsPageSize, setFindingsPageSize] = useState(10);
  const [findingPriorityRankings, setFindingPriorityRankings] = useState<FindingPriority[]>([]);
  const [findingPrioritySourceKey, setFindingPrioritySourceKey] = useState("");
  const [findingPrioritySummary, setFindingPrioritySummary] = useState("");
  const [findingPrioritySavedAt, setFindingPrioritySavedAt] = useState("");
  const [findingPriorityBusy, setFindingPriorityBusy] = useState(false);
  const [findingPriorityError, setFindingPriorityError] = useState("");
  const [aiReviewPage, setAiReviewPage] = useState(1);
  const [aiReviewPageSize, setAiReviewPageSize] = useState(10);
  const [aiReviewSearch, setAiReviewSearch] = useState("");
  const [aiReviewUploaderFilter, setAiReviewUploaderFilter] = useState("mine");
  const [assessmentSearch, setAssessmentSearch] = useState("");
  const [reportSearch, setReportSearch] = useState("");
  const [shortcutModifier, setShortcutModifier] = useState("Ctrl");
  const [assessmentFilter, setAssessmentFilter] = useState("All");
  const [uploaderFilter, setUploaderFilter] = useState("all");
  const [issueUploaderFilter, setIssueUploaderFilter] = useState("mine");
  const assessmentSearchRef = useRef<HTMLInputElement>(null);
  const reportSearchRef = useRef<HTMLInputElement>(null);
  const findingSearchRef = useRef<HTMLInputElement>(null);
  const visitLoggedRef = useRef(false);
  const [settingsView, setSettingsView] = useState("Target & scope");
  const [themePreference, setThemePreference] = useState<ThemePreference>("dark");
  const [groqSetupComplete, setGroqSetupComplete] = useState(false);
  const [setupStep, setSetupStep] = useState(1);
  const [setupZapInstalled, setSetupZapInstalled] = useState(false);
  const [setupAuthorized, setSetupAuthorized] = useState(false);
  const [setupJsonReady, setSetupJsonReady] = useState(false);
  const [setupImportOpen, setSetupImportOpen] = useState(false);
  const [groqTestBusy, setGroqTestBusy] = useState(false);
  const [groqTestResult, setGroqTestResult] = useState("");
  const [groqTestError, setGroqTestError] = useState("");
  const [aiSettingsReady, setAiSettingsReady] = useState(false);
  const [selectedFindingId, setSelectedFindingId] = useState("");
  const [findingActionMeta, setFindingActionMeta] = useState<Record<string, FindingActionMeta>>({});
  const [findingActionMetaOwner, setFindingActionMetaOwner] = useState("");
  const [findingActionDialog, setFindingActionDialog] = useState<FindingActionDialog | null>(null);
  const [autoFixFindingId, setAutoFixFindingId] = useState("");
  const [autoFixView, setAutoFixView] = useState<"analysis" | "autofix">("analysis");
  const [deleteAuditTarget, setDeleteAuditTarget] = useState<Scan | null>(null);
  const [clearAuditConfirmText, setClearAuditConfirmText] = useState("");
  const [aiRunningIds, setAiRunningIds] = useState<string[]>([]);
  const [aiError, setAiError] = useState("");
  const [repositoryEvidenceLoadingIds, setRepositoryEvidenceLoadingIds] = useState<string[]>([]);
  const [repositoryEvidenceErrors, setRepositoryEvidenceErrors] = useState<Record<string, string>>({});
  const [repositoryEvidenceModalId, setRepositoryEvidenceModalId] = useState("");
  const [githubConnection, setGithubConnection] = useState<GithubConnection>({ status: "not_connected" });
  const [githubOAuthReady, setGithubOAuthReady] = useState(false);
  const [githubBusy, setGithubBusy] = useState(false);
  const [githubError, setGithubError] = useState("");
  const [target, setTarget] = useState({
    name: "",
    url: "",
    application_description: "",
    owner_contact: "",
    authorized: false,
    in_scope: "",
    out_of_scope: "",
  });

  useEffect(() => {
    setShortcutModifier(/Mac|iPhone|iPad/.test(window.navigator.platform) ? "⌘" : "Ctrl");
  }, []);

  useEffect(() => {
    if (!userEmail) { setFindingActionMeta({}); setFindingActionMetaOwner(""); return; }
    try {
      setFindingActionMeta(JSON.parse(window.localStorage.getItem(`finding-actions:${userEmail.toLowerCase()}`) || "{}"));
    } catch { setFindingActionMeta({}); }
    setFindingActionMetaOwner(userEmail.toLowerCase());
  }, [userEmail]);

  useEffect(() => {
    if (userEmail && findingActionMetaOwner === userEmail.toLowerCase()) window.localStorage.setItem(`finding-actions:${userEmail.toLowerCase()}`, JSON.stringify(findingActionMeta));
  }, [findingActionMeta, findingActionMetaOwner, userEmail]);

  useEffect(() => {
    try {
      const completed = window.sessionStorage.getItem(SETUP_DONE_SESSION_KEY) === "true";
      const savedStep = Number(window.sessionStorage.getItem(SETUP_STEP_SESSION_KEY) || "1");
      setGroqSetupComplete(completed);
      setSetupStep(Math.min(3, Math.max(1, Number.isFinite(savedStep) ? savedStep : 1)));
      setSetupZapInstalled(window.sessionStorage.getItem("web-assessment-zap-installed") === "true");
      setSetupAuthorized(window.sessionStorage.getItem("web-assessment-test-authorized") === "true");
      setSetupJsonReady(window.sessionStorage.getItem("web-assessment-zap-json-ready") === "true");
    } finally {
      setAiSettingsReady(true);
    }
  }, []);

  useEffect(() => {
    const focusCurrentSearch = (event: KeyboardEvent) => {
      if (!(event.metaKey || event.ctrlKey) || event.altKey || event.key.toLowerCase() !== "k") return;
      const input = section === "Reports"
        ? reportSearchRef.current
        : section === "Vulnerability Findings" && !selectedFindingId
          ? findingSearchRef.current
          : section === "Dashboard" || section === "Assessments"
            ? assessmentSearchRef.current
            : null;
      if (!input) return;
      event.preventDefault();
      input.focus();
      input.select();
    };
    window.addEventListener("keydown", focusCurrentSearch);
    return () => window.removeEventListener("keydown", focusCurrentSearch);
  }, [section, selectedFindingId]);

  useEffect(() => {
    try {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === "light" || saved === "dark" || saved === "system") setThemePreference(saved);
    } catch { /* Keep the dark default if browser storage is unavailable. */ }
  }, []);

  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      document.documentElement.dataset.theme = themePreference === "system"
        ? media.matches ? "dark" : "light"
        : themePreference;
    };
    apply();
    if (themePreference !== "system") return;
    media.addEventListener("change", apply);
    return () => media.removeEventListener("change", apply);
  }, [themePreference]);

  function chooseTheme(preference: ThemePreference) {
    setThemePreference(preference);
    try { window.localStorage.setItem(THEME_STORAGE_KEY, preference); } catch { /* Apply for this visit even if storage is blocked. */ }
  }

  useEffect(() => {
    let active = true;
    const githubErrors: Record<string, string> = {
      not_configured: "GitHub OAuth is not configured for this website.",
      state: "The GitHub sign-in request expired or could not be verified. Try again.",
      cancelled: "GitHub sign-in was cancelled.",
      exchange: "GitHub could not complete sign-in.",
      backend_unavailable: "The workbench could not verify repository access. Try again later.",
      network: "Could not reach GitHub or the workbench API.",
    };
    const query = new URLSearchParams(window.location.search);
    const githubErrorCode = query.get("github_error");
    const githubConnected = query.get("github") === "connected";
    const githubUnverified = query.get("github") === "unverified";
    if (githubErrorCode) setGithubError(githubErrors[githubErrorCode] ?? "GitHub connection could not be completed.");
    if (githubConnected) setNotice("GitHub repository access connected.");
    if (githubUnverified) setNotice("Signed in with GitHub. Repository access is UNVERIFIED; code evidence is unavailable until access to the configured repository is granted.");
    if (githubErrorCode) setLoginError(githubErrors[githubErrorCode] ?? "GitHub sign-in could not be completed.");
    if (githubErrorCode || githubConnected || githubUnverified) window.history.replaceState(null, "", window.location.pathname);
    void Promise.all([
      fetch(`${API}/auth/session`, { credentials: "same-origin", cache: "no-store" }).then((response) => response.json()),
      fetch("/api/auth/github/config", { cache: "no-store" }).then((response) => response.json()),
    ]).then(([session, github]) => {
      if (!active) return;
      setAuthConfigured(Boolean(session.configured && github.configured));
      setAuthenticated(Boolean(session.authenticated));
      setUserSurname(String(session.surname ?? ""));
      setUserEmail(String(session.email ?? "").toLowerCase());
      setGithubOAuthReady(Boolean(github.configured));
      if (session.authenticated) void refreshGithubConnection();
      if (session.authenticated && !visitLoggedRef.current) {
        visitLoggedRef.current = true;
        void apiFetch(`${API}/activity/visit`, { method: "POST" }).then(() => refreshActivity()).catch(() => undefined);
      }
    }).catch(() => {
      if (active) {
        setAuthConfigured(false);
        setLoginError("The sign-in service cannot be reached. For local use, start the backend service on port 8000, then reload this page.");
      }
    }).finally(() => { if (active) setAuthLoading(false); });
    const expired = () => {
      setAuthenticated(false); setLoginError("Your sign-in expired. Please sign in again.");
      try { [SETUP_DONE_SESSION_KEY, SETUP_STEP_SESSION_KEY, "web-assessment-zap-installed", "web-assessment-test-authorized", "web-assessment-zap-json-ready"].forEach((key) => window.sessionStorage.removeItem(key)); } catch { /* The setup gate will reset on the next sign-in. */ }
      setGroqSetupComplete(false);
      setSetupStep(1); setSetupZapInstalled(false); setSetupAuthorized(false); setSetupJsonReady(false); setSetupImportOpen(false); setActivities([]); setUserSurname("");
      setTargets([]); setScans([]); setFindings([]); setRegistered(null); setHealth(null);
    };
    window.addEventListener("assessment-session-expired", expired);
    return () => { active = false; window.removeEventListener("assessment-session-expired", expired); };
  }, []);

  async function signOut() {
    try { await fetch(`${API}/auth/logout`, { method: "POST", credentials: "same-origin" }); } catch { /* Clear the local view even if the server is unavailable. */ }
    try { [SETUP_DONE_SESSION_KEY, SETUP_STEP_SESSION_KEY, "web-assessment-zap-installed", "web-assessment-test-authorized", "web-assessment-zap-json-ready"].forEach((key) => window.sessionStorage.removeItem(key)); } catch { /* Clear setup state on the next sign-in. */ }
    setGroqSetupComplete(false);
    setSetupStep(1); setSetupZapInstalled(false); setSetupAuthorized(false); setSetupJsonReady(false); setSetupImportOpen(false); setActivities([]); setUserSurname("");
    setAuthenticated(false);
    setTargets([]); setScans([]); setFindings([]);
  }

  async function refreshHealth() {
    if (DEMO_MODE) {
      setHealth({
        services: {
          api: { status: "disconnected", detail: "Browser-only preview" },
          database: { status: "disconnected", detail: "Backend not connected" },
          zap: { status: "disconnected", detail: "Not available in preview" },
          ai: { status: "disconnected", detail: "Not configured" },
        },
      });
      return;
    }
    try {
      const response = await apiFetch(`${API}/health`);
      setHealth(await readApiJson(response));
    } catch {
      setHealth({
        services: {
          api: { status: "disconnected", detail: "API unavailable" },
          database: { status: "disconnected", detail: "Could not check service" },
          zap: { status: "disconnected", detail: "Could not check service" },
          ai: { status: "disconnected", detail: "Not configured" },
        },
      });
    }
  }

  async function refreshGithubConnection() {
    if (DEMO_MODE) return;
    try {
      const response = await apiFetch(`${API}/github/connection`);
      if (response.ok) setGithubConnection(await readApiJson(response) as GithubConnection);
      else if (response.status === 401) setGithubConnection({ status: "not_connected" });
      else setGithubConnection({ status: "unverified", repository_status: "UNVERIFIED repository", detail: "Could not check GitHub repository access." });
    } catch {
      setGithubConnection({ status: "unverified", repository_status: "UNVERIFIED repository", detail: "Could not reach GitHub connection status." });
    }
  }

  async function disconnectGithub() {
    setGithubBusy(true); setGithubError("");
    try {
      const response = await apiFetch(`${API}/github/disconnect`, { method: "POST" });
      if (!response.ok) throw new Error((await response.text()).slice(0, 240));
      setGithubConnection({ status: "not_connected" });
    } catch (error) {
      setGithubError(error instanceof Error ? error.message : "GitHub could not be disconnected.");
    } finally { setGithubBusy(false); }
  }

  async function loadWorkspace() {
    if (DEMO_MODE) {
      const state = loadDemoState();
      setTargets(state.targets);
      setRegistered(state.targets[0] ?? null);
      setFindings(state.findings);
      setScans(state.scans);
      return;
    }
    const [targetResponse, scanResponse, findingResponse, activityResponse] = await Promise.all([
      apiFetch(`${API}/targets`),
      apiFetch(`${API}/scans`),
      apiFetch(`${API}/findings`),
      apiFetch(`${API}/activity`).catch(() => null),
    ]);
    const [targetRows, scanRows, findingRows, activityRows] = await Promise.all([
      targetResponse.ok ? readApiJson(targetResponse) : [],
      scanResponse.ok ? readApiJson(scanResponse) : [],
      findingResponse.ok ? readApiJson(findingResponse) : [],
      activityResponse?.ok ? readApiJson(activityResponse) : [],
    ]);
    setTargets(targetRows as RegisteredTarget[]);
    setRegistered((current) =>
      current ? (targetRows as RegisteredTarget[]).find((row) => row.id === current.id) ?? current : (targetRows as RegisteredTarget[])[0] ?? null,
    );
    setScans(scanRows as Scan[]);
    setFindings(findingRows as Finding[]);
    setActivities(activityRows as ActivityEvent[]);
  }

  async function refreshActivity() {
    if (DEMO_MODE) return;
    try {
      const response = await apiFetch(`${API}/activity`);
      if (response.ok) {
        setActivities((await readApiJson(response)) as ActivityEvent[]);
        setActivityNow(Date.now());
      }
    } catch { /* Activity history can refresh on the next workspace load. */ }
  }

  useEffect(() => {
    if (section !== "Pentest activity") return;
    void refreshActivity();
    const interval = window.setInterval(() => {
      setActivityNow(Date.now());
      void refreshActivity();
    }, 30_000);
    return () => window.clearInterval(interval);
  }, [section]);


  useEffect(() => {
    if (!authenticated) return;
    void refreshHealth();
    const timer = setInterval(() => void refreshHealth(), 15000);
    return () => clearInterval(timer);
  }, [authenticated]);

  useEffect(() => {
    if (!authenticated) return;
    void loadWorkspace().catch(() => {
      setNoticeError(true);
      setNotice("Could not load assessments from the API. Refresh to try again.");
    });
  }, [authenticated]);

  useEffect(() => {
    if (!authenticated || DEMO_MODE || !scans.some((scan) => scan.status === "running")) return;
    const timer = setInterval(() => {
      void Promise.all([apiFetch(`${API}/scans`), apiFetch(`${API}/findings`)]).then(async ([scanResponse, findingResponse]) => {
        if (scanResponse.ok) setScans((await readApiJson(scanResponse)) as Scan[]);
        if (findingResponse.ok) setFindings((await readApiJson(findingResponse)) as Finding[]);
      }).catch(() => undefined);
    }, 3000);
    return () => clearInterval(timer);
  }, [authenticated, scans]);

  useEffect(() => {
    if (!processingScanId || !processingDataReady || !scans.some((scan) => scan.id === processingScanId)) return;
    // Show the report as soon as its imported ZAP findings are available.
    // AI reviews continue in the background and update the snapshot as they finish.
    setProcessingPhase("complete");
  }, [processingScanId, processingDataReady, scans]);

  function openRegisterForm() {
    setFormMode("target");
    setTarget({
      name: "Contnental Fitness Gym",
      url: "https://contnental-gym.vercel.app/",
      application_description: "Fitness and strength-conditioning gym website in Davao City.",
      owner_contact: "Earl",
      authorized: false,
      in_scope: "https://contnental-gym.vercel.app/",
      out_of_scope: "https://contnental-gym.vercel.app/login\nhttps://contnental-gym.vercel.app/register",
    });
    setNotice("");
    setSection("Settings");
    setSettingsView("Target & scope");
    setShowForm(true);
  }

  function startNewAssessment() {
    setNotice("");
    setNoticeError(false);
    setAiError("");
    const currentTarget = registered ?? targets[0];
    if (currentTarget) {
      setAssessmentTargetId(currentTarget.id);
      setTarget({
        name: currentTarget.name,
        url: currentTarget.url,
        application_description: currentTarget.application_description,
        owner_contact: currentTarget.owner_contact,
        authorized: true,
        in_scope: currentTarget.in_scope.join("\n"),
        out_of_scope: currentTarget.out_of_scope.join("\n"),
      });
    } else {
      setAssessmentTargetId("new");
      setTarget({
        name: "Contnental Fitness Gym",
        url: "https://contnental-gym.vercel.app/",
        application_description: "Fitness and strength-conditioning gym website in Davao City.",
        owner_contact: "Earl",
        authorized: false,
        in_scope: "https://contnental-gym.vercel.app/",
        out_of_scope: "https://contnental-gym.vercel.app/login\nhttps://contnental-gym.vercel.app/register",
      });
    }
    setAssessmentFile(null);
    setFormMode("assessment");
    setShowForm(true);
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setNotice("");
    try {
      if (DEMO_MODE) {
        const parsed = new URL(target.url);
        if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("Enter a complete HTTP or HTTPS website URL.");
        const normalized: RegisteredTarget = {
          id: `demo-${Date.now()}`,
          name: parsed.hostname,
          url: parsed.href,
          application_description: "",
          owner_contact: "",
          in_scope: [parsed.href],
          out_of_scope: [],
        };
        const rows = [normalized, ...targets.filter((row) => row.url !== normalized.url)];
        saveDemoState({ targets: rows });
        setRegistered(normalized);
        setTargets(rows);
        setNotice("Saved in this browser only. The preview did not contact the site or start a scan.");
        setShowForm(false);
        return;
      }
      const response = await apiFetch(`${API}/targets/validate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...target,
          in_scope: target.in_scope.split("\n").map((item) => item.trim()).filter(Boolean),
          out_of_scope: target.out_of_scope.split("\n").map((item) => item.trim()).filter(Boolean),
        }),
      });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.detail || "Could not validate target");
      const savedTarget = data.target as RegisteredTarget;
      setRegistered(savedTarget);
      setTargets((rows) => [savedTarget, ...rows.filter((row) => row.id !== savedTarget.id)]);
      setNotice(data.message as string);
      setShowForm(false);
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Unable to reach API");
      setNoticeError(true);
    } finally {
      setBusy(false);
    }
  }

  async function submitAssessment(event: React.FormEvent) {
    event.preventDefault();
    if (!assessmentFile) {
      setNotice("Choose a ZAP .json report.");
      setNoticeError(true);
      return;
    }
    setBusy(true);
    setNotice("");
    setNoticeError(false);
    setProcessingPhase("upload");
    setProcessingDataReady(false);
    setProcessingFindingCount(0);
    setProcessingTargetName(selectedAssessmentTarget?.name ?? target.name);
    const returnSection = section;
    setSection("Assessment Progress");
    setShowForm(false);
    try {
      let assessmentTarget = targets.find((row) => row.id === assessmentTargetId)
        ?? (registered?.id === assessmentTargetId ? registered : null);
      if (assessmentTargetId === "new") {
        if (DEMO_MODE) {
          throw new Error("The preview can save a target locally, but report import needs the connected API.");
        }
        const targetResponse = await apiFetch(`${API}/targets/validate`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...target,
            in_scope: target.in_scope.split("\n").map((item) => item.trim()).filter(Boolean),
            out_of_scope: target.out_of_scope.split("\n").map((item) => item.trim()).filter(Boolean),
          }),
        });
        const targetResult = await readApiJson(targetResponse);
        if (!targetResponse.ok) throw new Error(targetResult.detail || "Could not validate target");
        assessmentTarget = targetResult.target as RegisteredTarget;
        setRegistered(assessmentTarget);
        setTargets((rows) => [assessmentTarget!, ...rows.filter((row) => row.id !== assessmentTarget!.id)]);
        setAssessmentTargetId(assessmentTarget.id);
      }
      if (!assessmentTarget) throw new Error("Choose or register a target before importing the report.");

      const form = new FormData();
      form.append("file", assessmentFile);
      const response = await apiFetch(`${API}/targets/${assessmentTarget.id}/scans/import-zap`, { method: "POST", body: form });
      const result = await readApiJson(response);
      if (!response.ok) throw new Error(result.detail || "Report import failed");
      const scanId = String(result.scan_id || "");
      const importedCount = Number(result.findings_imported || 0);
      setProcessingScanId(scanId);
      setProcessingFindingCount(importedCount);
      setProcessingTargetName(assessmentTarget.name);
      setProcessingPhase(importedCount > 0 ? "analysis" : "complete");
      setNotice("");
      setNoticeError(false);
      setShowForm(false);
      await loadWorkspace();
      if (setupImportOpen) {
        window.sessionStorage.setItem(SETUP_DONE_SESSION_KEY, "true");
        window.sessionStorage.removeItem(SETUP_STEP_SESSION_KEY);
        setGroqSetupComplete(true);
        setSetupImportOpen(false);
        setNotice(`Your ZAP report was uploaded by ${userSurname || "you"}. It is now visible in Pentest activity.`);
      }
      setProcessingDataReady(true);
    } catch (error) {
      setSection(returnSection);
      setShowForm(true);
      setNotice(error instanceof TypeError ? "Could not reach the assessment API. Check the connection and retry." : error instanceof Error ? error.message : "Could not import the ZAP report.");
      setNoticeError(true);
    } finally {
      setBusy(false);
    }
  }

  async function importZap(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file || !registered) return;
    setBusy(true);
    setNotice("");
    setNoticeError(false);
    try {
      const form = new FormData();
      form.append("file", file);
      const response = await apiFetch(`${API}/targets/${registered.id}/scans/import-zap`, { method: "POST", body: form });
      let data: Record<string, unknown>;
      try {
        data = await response.json();
      } catch {
        throw new Error("The API returned an unreadable response. Check the hosted API status and try again.");
      }
      if (!response.ok) throw new Error(String(data.detail || "Report import failed"));
      setNotice(`Imported ${data.findings_imported} scanner observations. ${data.instances_skipped_outside_scope} out-of-scope instances were skipped.`);
      await loadWorkspace();
    } catch (error) {
      setNotice(error instanceof TypeError ? "Could not reach the hosted API. It may be waking up; wait briefly and retry." : error instanceof Error ? error.message : "Could not import the ZAP report");
      setNoticeError(true);
    } finally {
      setBusy(false);
      event.target.value = "";
    }
  }

  async function decideFinding(item: Finding, verification: "confirmed" | "rejected" | "needs_review") {
    try {
      const response = await apiFetch(`${API}/findings/${item.id}/verification`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ verification, comment: item.assessor_comment || "" }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not save decision");
      setFindings((rows) => rows.map((row) => row.id === item.id ? data as Finding : row));
      await refreshActivity();
      setNoticeError(false);
      setNotice(`Finding marked ${verification.replace("_", " ")}. This decision is saved to the audit.`);
    } catch (error) {
      setNoticeError(true);
      setNotice(error instanceof Error ? error.message : "Could not save decision");
    }
  }

  async function setEffortTimer(findingId: string, action: "start" | "stop") {
    setActivityActionBusy(`${findingId}:${action}`);
    try {
      const response = await apiFetch(`${API}/findings/${findingId}/effort/${action}`, { method: "POST" });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.detail || "Could not update the effort timer.");
      setActivityNow(Date.now());
      await refreshActivity();
      setNoticeError(false);
      setNotice(action === "start" ? "Work timer started." : "Work time saved to Pentest activity.");
    } catch (error) {
      setNoticeError(true);
      setNotice(error instanceof Error ? error.message : "Could not update the effort timer.");
    } finally {
      setActivityActionBusy("");
    }
  }

  async function setFinalPresentationSelection(findingId: string, selected: boolean) {
    setActivityActionBusy(`${findingId}:presentation`);
    try {
      const response = await apiFetch(`${API}/findings/${findingId}/presentation-selection`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ selected }),
      });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.detail || "Could not update the final presentation pool.");
      await refreshActivity();
      setNoticeError(false);
      setNotice(selected ? "Added to the final presentation pool." : "Removed from the final presentation pool.");
    } catch (error) {
      setNoticeError(true);
      setNotice(error instanceof Error ? error.message : "Could not update the final presentation pool.");
    } finally {
      setActivityActionBusy("");
    }
  }

  function saveAiProviderSettings(): boolean {
    if (health?.services?.ai?.status !== "configured") {
      setNoticeError(true);
      setNotice("The server-side GROQ_API_KEY is not configured yet. Add it to the backend environment, then refresh service status.");
      return false;
    }
    try {
      window.sessionStorage.setItem(SETUP_DONE_SESSION_KEY, "true");
      setAiError("");
      setNoticeError(false);
      setNotice("The server-side Groq connection is ready. AI reviews run through the backend.");
      return true;
    } catch {
      setNoticeError(true);
      setNotice("This browser could not save the setup state.");
      return false;
    }
  }

  function updateGroqApiKey(value: string) {
    void value;
  }

  async function testGroqConnection(): Promise<boolean> {
    setGroqTestBusy(true);
    setGroqTestError("");
    setGroqTestResult("");
    try {
      const response = await apiFetch(`${API}/health`);
      const data = await readApiJson(response);
      const service = data.services?.ai;
      if (!response.ok || service?.status !== "configured") throw new Error(String(service?.detail || "Server-side Groq is not configured."));
      setHealth(data as Health);
      setGroqTestResult(String(service.detail || "Server-side Groq is ready."));
      return true;
    } catch (error) {
      setGroqTestError(error instanceof Error ? error.message : "Groq connection test failed.");
      return false;
    } finally {
      setGroqTestBusy(false);
    }
  }

  async function finishGroqSetup() {
    if (await testGroqConnection() && saveAiProviderSettings()) {
      setGroqTestError("");
      setSetupStep(2);
      window.sessionStorage.setItem(SETUP_STEP_SESSION_KEY, "2");
    }
  }

  function openSetupImport() {
    setTarget({ name: "", url: "", application_description: "", owner_contact: userSurname, authorized: false, in_scope: "", out_of_scope: "" });
    setAssessmentTargetId("new");
    setAssessmentFile(null);
    setFormMode("assessment");
    setNotice("");
    setShowForm(true);
    setSetupImportOpen(true);
  }

  async function completePentest(scan: Scan) {
    try {
      const response = await apiFetch(`${API}/scans/${scan.id}/complete`, { method: "POST" });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.detail || "Could not complete this pentest.");
      setNotice(`Pentest marked complete by ${userSurname || "you"}.`);
      await loadWorkspace();
    } catch (error) {
      setNoticeError(true);
      setNotice(error instanceof Error ? error.message : "Could not complete this pentest.");
    }
  }

  async function analyzeFinding(item: Finding) {
    setAiError("");
    setNotice("");
    setNoticeError(false);
    setAiRunningIds((ids) => ids.includes(item.id) ? ids : [...ids, item.id]);
    try {
      const response = await apiFetch(`${API}/findings/${item.id}/analyze`, aiAnalysisRequestOptions());
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.detail || "AI suggestions failed");
      setFindings((rows) => rows.map((row) => row.id === item.id ? data as Finding : row));
      await refreshActivity();
      setNotice(`${data.ai_analysis?.provider ?? "AI suggestions"} is ready. Check the evidence and suggested fix before confirming the finding.`);
    } catch (error) {
      const message = error instanceof TypeError ? "Could not reach the AI. Check the backend connection and retry." : error instanceof Error ? error.message : "AI suggestions failed.";
      setAiError(message);
      setNotice("Groq review failed. No analysis was saved. See the details in this finding.");
      setNoticeError(true);
    } finally {
      setAiRunningIds((ids) => ids.filter((id) => id !== item.id));
    }
  }

  async function loadRepositoryEvidence(item: Finding) {
    setRepositoryEvidenceErrors((errors) => ({ ...errors, [item.id]: "" }));
    setRepositoryEvidenceLoadingIds((ids) => ids.includes(item.id) ? ids : [...ids, item.id]);
    try {
      const response = await apiFetch(`${API}/findings/${item.id}/repository-context`, { method: "POST" });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.detail || "Could not load repository source evidence.");
      setFindings((rows) => rows.map((row) => row.id === item.id ? data as Finding : row));
    } catch (error) {
      setRepositoryEvidenceErrors((errors) => ({ ...errors, [item.id]: error instanceof Error ? error.message : "Could not load repository source evidence." }));
    } finally {
      setRepositoryEvidenceLoadingIds((ids) => ids.filter((id) => id !== item.id));
    }
  }

  function openRepositoryEvidence(item: Finding) {
    setRepositoryEvidenceModalId(item.id);
    if (!(item.repository_context?.files?.length) && githubConnection.status === "connected") {
      void loadRepositoryEvidence(item);
    }
  }

  async function runFindingAction(action: string, item: Finding, value?: string, notes = "") {
    const updateMetadata = (patch: FindingActionMeta) => setFindingActionMeta((current) => ({
      ...current, [item.id]: { ...current[item.id], ...patch },
    }));
    const saveLifecycle = async (payload: { action: "fix_implemented" | "retested"; passed?: boolean; notes?: string }) => {
      const response = await apiFetch(`${API}/findings/${item.id}/lifecycle`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
      });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.detail || "Could not update finding lifecycle.");
      setFindings((rows) => rows.map((row) => row.id === item.id ? data as Finding : row));
      await refreshActivity();
      setNoticeError(false);
      setNotice(payload.action === "fix_implemented" ? "Fix implementation recorded for assessor follow-up." : `Retest recorded as ${payload.passed ? "passed" : "failed"}.`);
    };
    if (["Add task", "Snooze", "Mark as solved", "Retest", "Adjust severity"].includes(action) && value === undefined) {
      setFindingActionDialog({ findingId: item.id, action, value: action === "Snooze" ? "7" : action === "Adjust severity" ? item.severity_override || displaySeverityLabel(item.scanner_severity) : action === "Retest" ? "passed" : "", notes: "" });
      return;
    }
    try {
      if (action === "View AutoFix") { setAutoFixView("autofix"); setAutoFixFindingId(item.id); if (!item.ai_analysis && !DEMO_MODE) await analyzeFinding(item); return; }
      if (action === "View attack analysis") { setAutoFixView("analysis"); setAutoFixFindingId(item.id); return; }
      if (action === "Regenerate AutoFix") { setAutoFixView("autofix"); setAutoFixFindingId(item.id); await analyzeFinding(item); return; }
      if (action === "Add task") {
        updateMetadata({ task: (value || "").trim() }); setNotice("Task saved in this browser for this signed-in user."); setNoticeError(false);
        return;
      }
      if (action === "Snooze") {
        const days = value || "";
        if (!["1", "7", "30"].includes(days.trim())) throw new Error("Choose 1, 7, or 30 days.");
        updateMetadata({ snoozed_until: new Date(Date.now() + Number(days) * 86400000).toISOString() });
        setNotice(`Finding snoozed for ${days} days on this browser.`); setNoticeError(false); return;
      }
      if (action === "Ignore" || action === "Not an issue") { await decideFinding(item, "rejected"); return; }
      if (action === "Adjust severity") {
        const normalized = (value || "").trim().toLowerCase();
        const chosen = ({ critical: "Critical", high: "High", medium: "Medium", low: "Low", informational: "Informational", info: "Informational" } as Record<string, string>)[normalized];
        if (!chosen) throw new Error("Choose Critical, High, Medium, Low, or Informational.");
        const response = await apiFetch(`${API}/findings/${item.id}/severity`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ severity: chosen }) });
        const data = await readApiJson(response);
        if (!response.ok) throw new Error(data.detail || "Could not adjust severity.");
        setFindings((rows) => rows.map((row) => row.id === item.id ? data as Finding : row));
        setNoticeError(false); setNotice(`Assessor severity set to ${chosen}; the original ZAP severity remains recorded.`); return;
      }
      if (action === "Copy link") {
        await navigator.clipboard.writeText(`${window.location.origin}/?finding=${encodeURIComponent(item.id)}`);
        setNotice("Direct finding link copied."); setNoticeError(false); return;
      }
      if (action === "Mark as solved") {
        if (item.verification !== "confirmed") throw new Error("Confirm the finding first, then record that its fix was implemented.");
        if (value !== "confirmed") throw new Error("Confirm that a human has implemented the fix before continuing.");
        await saveLifecycle({ action: "fix_implemented", notes: notes || "Human assessor confirmed fix implementation." }); return;
      }
      if (action === "Retest") {
        if (!item.fix_implemented_at) throw new Error("Record the implemented fix before retesting.");
        const passed = value === "passed";
        if (!passed && value !== "failed") throw new Error("Choose whether the retest passed or failed.");
        await saveLifecycle({ action: "retested", passed, notes });
      }
    } catch (error) {
      setNoticeError(true);
      setNotice(error instanceof Error ? error.message : "Could not complete this finding action.");
    }
  }

  function findingActionsMenu(item: Finding) {
    return <details className="finding-actions-menu"><summary aria-label={`Actions for ${item.title}`} title="Actions"><IconMore size={18} /></summary><div className="finding-actions-popover" role="menu"><span>Actions</span>{["View AutoFix", "Regenerate AutoFix", "Add task", "Mark as solved", "Retest", "Snooze", "Ignore", "Not an issue", "Adjust severity", "Copy link"].map((action) => <button type="button" role="menuitem" key={action} disabled={(action === "Mark as solved" && item.verification !== "confirmed") || (action === "Retest" && !item.fix_implemented_at)} onClick={(event) => { const menu = event.currentTarget.closest("details"); if (menu) menu.open = false; void runFindingAction(action, item); }}>{action}</button>)}</div></details>;
  }

  async function submitFindingActionDialog() {
    if (!findingActionDialog) return;
    const item = findings.find((finding) => finding.id === findingActionDialog.findingId);
    if (!item) { setFindingActionDialog(null); return; }
    await runFindingAction(findingActionDialog.action, item, findingActionDialog.value, findingActionDialog.notes);
    setFindingActionDialog(null);
  }

  async function prioritizeFindingsWithGroq() {
    const candidates = filteredFindings.filter((item) => item.verification === "needs_review" && workloadMatchesForFinding(item).length === 0).slice(0, 50);
    if (!candidates.length) return;
    if (health?.services?.ai?.status !== "configured") {
      setSettingsView("AI provider");
      setSection("Settings");
      return;
    }
    const sourceKey = candidates.map((item) => item.id).sort().join("|");
    setFindingPriorityBusy(true);
    setFindingPriorityError("");
    try {
      const response = await apiFetch("/api/findings-priority", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          findings: candidates.map((item) => ({
            id: item.id,
            title: item.title,
            category: item.category,
            severity: item.scanner_severity,
            url: item.url,
            evidence: item.evidence,
            description: item.description,
            ai_severity: item.ai_analysis?.result.suggested_severity,
            evidence_assessment: item.ai_analysis?.result.evidence_assessment,
            ai_explanation: item.ai_analysis?.result.explanation,
            duplicate_uploaders: workloadMatchesForFinding(item),
          })),
        }),
      });
      const data = await readApiJson(response) as { detail?: string; summary?: string; rankings?: FindingPriority[] };
      if (!response.ok) throw new Error(data.detail || "Groq could not prioritize these findings.");
      if (!Array.isArray(data.rankings) || !data.rankings.length) throw new Error("Groq returned no ranking. Try again.");
      const summary = data.summary || "Groq ranked these open findings for human review.";
      const savedAt = new Date().toISOString();
      setFindingPriorityRankings(data.rankings);
      setFindingPrioritySourceKey(sourceKey);
      setFindingPrioritySummary(summary);
      setFindingPrioritySavedAt(savedAt);
      try {
        window.localStorage.setItem(`${FINDING_PRIORITY_STORAGE_PREFIX}${sourceKey}`, JSON.stringify({ rankings: data.rankings, summary, savedAt }));
      } catch { /* Keep the current ranking in memory if browser storage is unavailable. */ }
    } catch (error) {
      setFindingPriorityError(error instanceof Error ? error.message : "Groq could not rank these findings.");
    } finally {
      setFindingPriorityBusy(false);
    }
  }

  async function clearAudit(scan: Scan) {
    setBusy(true);
    setNotice("");
    setNoticeError(false);
    try {
      if (DEMO_MODE) {
        const nextScans = scans.filter((row) => row.id !== scan.id);
        const nextFindings = findings.filter((row) => row.scan_id !== scan.id);
        setScans(nextScans);
        setFindings(nextFindings);
        saveDemoState({ scans: nextScans, findings: nextFindings });
        setDeleteAuditTarget(null);
        setNotice(`Report deleted. Removed ${findings.length - nextFindings.length} findings and their review decisions.`);
        return;
      }
      const response = await apiFetch(`${API}/scans/${scan.id}`, { method: "DELETE" });
      const result = await readApiJson(response);
      if (!response.ok) throw new Error(result.detail || "Could not clear this audit");
      setScans((rows) => rows.filter((row) => row.id !== scan.id));
      setFindings((rows) => rows.filter((row) => row.scan_id !== scan.id));
      await refreshActivity();
      setDeleteAuditTarget(null);
      setNotice(`Report deleted. Removed ${result.findings_deleted} findings and their review decisions.`);
    } catch (error) {
      setNoticeError(true);
      setNotice(error instanceof Error ? error.message : "Could not clear the selected audit");
    } finally {
      setBusy(false);
    }
  }

  const targetFor = (scan: Scan) => targets.find((item) => item.id === scan.target_id);
  const uploaderName = (scan: Scan) => scan.uploaded_by_surname || "Unknown";
  const uploaderEmail = (scan: Scan) => (scan.uploaded_by_email || "").toLowerCase();
  const uploaderContact = (scan: Scan) => scan.uploaded_by_email || (scan.uploaded_by_surname ? "Email not recorded" : "Uploader not recorded");
  const uploaderMembers = [...new Map(scans.filter((scan) => uploaderEmail(scan) || uploaderName(scan) !== "Unknown").map((scan) => [uploaderEmail(scan) || `legacy:${uploaderName(scan).toLowerCase()}`, uploaderName(scan)] as const)).entries()];
  const matchesUploader = (scan: Scan, filter: string) => {
    const email = uploaderEmail(scan);
    const surname = uploaderName(scan).toLowerCase();
    if (filter === "all") return true;
    if (filter === "mine") return Boolean(userEmail && email === userEmail) || (!email && Boolean(userSurname) && surname === userSurname.toLowerCase());
    if (filter === "unknown") return !email && surname === "unknown";
    if (filter.startsWith("legacy:")) return !email && surname === filter.slice("legacy:".length);
    return email === filter;
  };
  const uploaderFilterValue = (scan: Scan) => uploaderEmail(scan) || (uploaderName(scan) === "Unknown" ? "unknown" : `legacy:${uploaderName(scan).toLowerCase()}`);
  const visibleScans = scans.filter((scan) => matchesUploader(scan, uploaderFilter));
  const matchesActivityUploader = (event: ActivityEvent) => uploaderFilter === "all"
    || (uploaderFilter === "mine" ? Boolean(userEmail) && event.user_email.toLowerCase() === userEmail : uploaderFilter.startsWith("legacy:") ? event.user_surname.toLowerCase() === uploaderFilter.slice("legacy:".length) : event.user_email.toLowerCase() === uploaderFilter);
  const visibleActivity = activities.filter(matchesActivityUploader);
  const pentestActivityEvents = visibleActivity.filter((event) => event.action !== "visited_workspace" && event.action !== "signed_in");
  const activityPageCount = Math.max(1, Math.ceil(pentestActivityEvents.length / activityPageSize));
  const currentActivityPage = Math.min(activityPage, activityPageCount);
  const paginatedPentestActivityEvents = pentestActivityEvents.slice((currentActivityPage - 1) * activityPageSize, currentActivityPage * activityPageSize);
  const uploaderFilterControl = (value: string, onChange: (value: string) => void, label = "Uploaded by") => <label className="uploader-filter"><span className="uploader-filter-label">{label}</span><select className="uploader-select" aria-label={`${label} filter`} value={value} onChange={(event) => onChange(event.target.value)}><option value="all">All uploaders</option><option value="mine">My uploads</option>{uploaderMembers.map(([key, surname]) => <option key={key} value={key}>{surname}{key.startsWith("legacy:") ? " · historical record" : ` · ${key}`}</option>)}{scans.some((scan) => !uploaderEmail(scan) && uploaderName(scan) === "Unknown") && <option value="unknown">Unknown · uploader not recorded</option>}</select></label>;
  const deleteConfirmationName = deleteAuditTarget ? targetFor(deleteAuditTarget)?.name ?? deleteAuditTarget.source : "";
  const canClearAudit = clearAuditConfirmText.trim().toLocaleLowerCase() === deleteConfirmationName.trim().toLocaleLowerCase();
  const findingsFor = (scanId: string) => findings.filter((item) => item.scan_id === scanId);
  const statsFor = (scan: Scan) => {
    const rows = findingsFor(scan.id);
    const needsReview = rows.filter((item) => item.verification === "needs_review").length;
    const analyzed = rows.filter((item) => Boolean(item.ai_analysis)).length;
    const criticalHigh = rows.filter((item) => severityRank(item.ai_analysis?.result.suggested_severity ?? item.scanner_severity)).length;
    let status: AssessmentStatus;
    if (scan.status === "running") status = "Processing";
    else if (scan.status === "failed") status = "Failed";
    else if (needsReview > 0) status = "Needs Review";
    else status = "Completed";
    const aiStatus = rows.length === 0
      ? "No findings"
      : analyzed === rows.length
        ? "Complete"
        : analyzed > 0
          ? `${analyzed} / ${rows.length} analyzed`
          : aiError
            ? "Unavailable"
            : aiRunningIds.some((id) => rows.some((item) => item.id === id))
              ? "Analyzing"
              : "Pending";
    return { rows, needsReview, analyzed, criticalHigh, status, aiStatus };
  };

  const assessmentCounts = {
    all: scans.length,
    processing: scans.filter((scan) => statsFor(scan).status === "Processing").length,
    needsReview: scans.filter((scan) => statsFor(scan).status === "Needs Review").length,
    completed: scans.filter((scan) => statsFor(scan).status === "Completed").length,
    failed: scans.filter((scan) => statsFor(scan).status === "Failed").length,
  };
  const findingsToReview = findings.filter((item) => item.verification === "needs_review").length;
  const candidateGroups = new Map<string, { key: string; ownerKey: string; ownerEmail: string; ownerSurname: string; title: string; fingerprint: string; instances: { finding: Finding; scan: Scan }[] }>();
  findings.forEach((finding) => {
    const scan = scans.find((row) => row.id === finding.scan_id);
    if (!scan) return;
    const ownerEmail = (scan.uploaded_by_email || finding.uploaded_by_email || "").toLowerCase();
    const ownerSurname = scan.uploaded_by_surname || finding.uploaded_by_surname || "Unknown";
    const ownerKey = ownerEmail || (ownerSurname !== "Unknown" ? `legacy:${ownerSurname.toLowerCase()}` : `unknown:${scan.id}`);
    const typeKey = finding.duplicate_fingerprint || `${vulnerabilityKey(finding.title)}::${finding.url.split("#")[0].replace(/\/+$/, "").toLowerCase()}`;
    const key = `${ownerKey}::${typeKey}`;
    const existing = candidateGroups.get(key) ?? { key, ownerKey, ownerEmail, ownerSurname, title: finding.title, fingerprint: typeKey, instances: [] };
    existing.instances.push({ finding, scan });
    candidateGroups.set(key, existing);
  });
  const presentationCandidates = [...candidateGroups.values()].map((candidate) => ({
    ...candidate,
    confirmedInstances: candidate.instances.filter(({ finding }) => finding.verification === "confirmed"),
    openInstances: candidate.instances.filter(({ finding }) => finding.verification === "needs_review"),
  }));
  const selectionEvents = [...activities].filter((event) => event.action === "final_presentation_selected" || event.action === "final_presentation_deselected").sort((a, b) => Date.parse(a.created_at ?? "") - Date.parse(b.created_at ?? ""));
  const latestPresentationSelection = new Map<string, boolean>();
  selectionEvents.forEach((event) => {
    const key = String(event.details.selection_key ?? "");
    if (key) latestPresentationSelection.set(key, event.action === "final_presentation_selected");
  });
  const finalPresentationPool = presentationCandidates.filter((candidate) => latestPresentationSelection.get(candidate.key) && candidate.confirmedInstances.length > 0);
  const selectionCountByOwner = new Map<string, number>();
  finalPresentationPool.forEach((candidate) => selectionCountByOwner.set(candidate.ownerKey, (selectionCountByOwner.get(candidate.ownerKey) ?? 0) + 1));
  const effortByFinding = new Map<string, number>();
  const openEffortTimers = new Map<string, ActivityEvent>();
  [...activities].filter((event) => event.action === "finding_effort_started" || event.action === "finding_effort_stopped").sort((a, b) => Date.parse(a.created_at ?? "") - Date.parse(b.created_at ?? "")).forEach((event) => {
    if (!event.finding_id) return;
    const timerKey = `${event.user_email.toLowerCase()}::${event.finding_id}`;
    if (event.action === "finding_effort_started") openEffortTimers.set(timerKey, event);
    else {
      const duration = Number(event.details.duration_seconds ?? 0);
      effortByFinding.set(event.finding_id, (effortByFinding.get(event.finding_id) ?? 0) + (Number.isFinite(duration) ? duration : 0));
      openEffortTimers.delete(timerKey);
    }
  });
  openEffortTimers.forEach((event) => {
    const elapsed = Math.max(0, Math.floor((activityNow - Date.parse(event.created_at ?? "")) / 1000));
    if (event.finding_id) effortByFinding.set(event.finding_id, (effortByFinding.get(event.finding_id) ?? 0) + elapsed);
  });
  const currentEffortTimer = [...openEffortTimers.values()].find((event) => event.user_email.toLowerCase() === userEmail.toLowerCase()) ?? null;
  const candidateByFindingId = new Map<string, (typeof presentationCandidates)[number]>();
  presentationCandidates.forEach((candidate) => candidate.instances.forEach(({ finding }) => candidateByFindingId.set(finding.id, candidate)));
  const workloadMatchesForFinding = (finding: Finding) => {
    const currentCandidate = candidateByFindingId.get(finding.id);
    if (!currentCandidate || currentCandidate.ownerKey.startsWith("unknown:")) return [];
    const targetIds = new Set(currentCandidate.instances.map(({ scan }) => scan.target_id));
    return presentationCandidates.filter((candidate) => candidate.ownerKey !== currentCandidate.ownerKey
      && !candidate.ownerKey.startsWith("unknown:")
      && candidate.fingerprint === currentCandidate.fingerprint
      && candidate.instances.some(({ scan }) => targetIds.has(scan.target_id)))
      .map((candidate) => {
        const selectedForPresentation = Boolean(latestPresentationSelection.get(candidate.key) && candidate.confirmedInstances.length > 0);
        const currentlyBeingReviewed = candidate.instances.some(({ finding: matchingFinding }) => [...openEffortTimers.values()].some((event) => event.finding_id === matchingFinding.id && event.user_email.toLowerCase() === candidate.ownerEmail));
        const state = selectedForPresentation && currentlyBeingReviewed
          ? "selected for final presentation; work timer running"
          : selectedForPresentation
            ? "selected for final presentation"
            : currentlyBeingReviewed
              ? "work timer running"
              : candidate.confirmedInstances.length
                ? "assessor confirmed"
                : candidate.openInstances.length
                  ? "awaiting assessor review"
                  : "marked not an issue";
        return { surname: candidate.ownerSurname, finding_count: candidate.instances.length, selected_for_presentation: selectedForPresentation, currently_being_reviewed: currentlyBeingReviewed, state };
      });
  };
  useEffect(() => {
    if (section !== "Pentest activity" || !currentEffortTimer) return;
    const timer = window.setInterval(() => setActivityNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [section, currentEffortTimer?.id]);
  const visiblePresentationCandidates = presentationCandidates.filter((candidate) => candidate.instances.some(({ scan }) => matchesUploader(scan, uploaderFilter)));
  const totalAssessmentEffort = [...effortByFinding.values()].reduce((total, seconds) => total + seconds, 0);
  const trackedMembers = new Set(presentationCandidates.filter((candidate) => !candidate.ownerKey.startsWith("unknown:")).map((candidate) => candidate.ownerKey)).size;
  const filteredAssessments = scans.filter((scan) => {
    const stats = statsFor(scan);
    const query = assessmentSearch.trim().toLowerCase();
    const targetInfo = targetFor(scan);
    const searchable = `${targetInfo?.name ?? ""} ${targetInfo?.url ?? ""} ${scan.source}`.toLowerCase();
    return matchesUploader(scan, uploaderFilter) && (assessmentFilter === "All" || stats.status === assessmentFilter) && (!query || searchable.includes(query));
  });
  const filteredReports = scans.filter((scan) => {
    const query = reportSearch.trim().toLowerCase();
    const info = targetFor(scan);
    return matchesUploader(scan, uploaderFilter) && (!query || `${info?.name ?? ""} ${info?.url ?? ""} ${scan.source} ${uploaderName(scan)} ${uploaderEmail(scan)}`.toLowerCase().includes(query));
  });

  const filteredFindings = findings.filter((item) => {
    const query = findingSearch.trim().toLowerCase();
    const searchable = `${item.title} ${item.category} ${item.url} ${item.description}`.toLowerCase();
    const sourceScan = scans.find((scan) => scan.id === item.scan_id);
    const issueOwnerEmail = (item.uploaded_by_email || (sourceScan ? uploaderEmail(sourceScan) : "")).toLowerCase();
    const issueOwnerSurname = (item.uploaded_by_surname || (sourceScan ? uploaderName(sourceScan) : "Unknown")).toLowerCase();
    const matchesIssueUploader = issueUploaderFilter === "all"
      || (issueUploaderFilter === "mine" ? Boolean(userEmail && issueOwnerEmail === userEmail) || (!issueOwnerEmail && Boolean(userSurname) && issueOwnerSurname === userSurname.toLowerCase()) : issueUploaderFilter === "unknown" ? !issueOwnerEmail && issueOwnerSurname === "unknown" : issueUploaderFilter.startsWith("legacy:") ? !issueOwnerEmail && issueOwnerSurname === issueUploaderFilter.slice("legacy:".length) : issueOwnerEmail === issueUploaderFilter);
    return matchesIssueUploader && (!findingPathFilter || endpointPath(item.url) === findingPathFilter)
      && (!findingScanFilter || item.scan_id === findingScanFilter)
      && (!query || searchable.includes(query))
      && (findingSeverityFilter === "Any risk level" || (item.severity_override || item.ai_analysis?.result?.suggested_severity || item.scanner_severity).toLowerCase() === findingSeverityFilter.toLowerCase())
      && (findingReviewFilter === "Any status" || item.verification === findingReviewFilter);
  });
  const openFindingsForFilter = filteredFindings.filter((item) => item.verification === "needs_review");
  const sharedOpenFindingsCount = openFindingsForFilter.filter((item) => workloadMatchesForFinding(item).length > 0).length;
  const uniqueOpenFindings = openFindingsForFilter.filter((item) => workloadMatchesForFinding(item).length === 0);
  const rankableFindings = uniqueOpenFindings.slice(0, 50);
  const findingPriorityKey = rankableFindings.map((item) => item.id).sort().join("|");
  useEffect(() => {
    if (!findingPriorityKey || findingPrioritySourceKey === findingPriorityKey) return;
    try {
      const saved = window.localStorage.getItem(`${FINDING_PRIORITY_STORAGE_PREFIX}${findingPriorityKey}`);
      const snapshot = saved ? JSON.parse(saved) as { rankings?: unknown; summary?: unknown; savedAt?: unknown } : null;
      if (snapshot && Array.isArray(snapshot.rankings) && snapshot.rankings.length > 0) {
        setFindingPriorityRankings(snapshot.rankings as FindingPriority[]);
        setFindingPrioritySourceKey(findingPriorityKey);
        setFindingPrioritySummary(typeof snapshot.summary === "string" ? snapshot.summary : "Saved Groq review order.");
        setFindingPrioritySavedAt(typeof snapshot.savedAt === "string" ? snapshot.savedAt : "");
      } else {
        setFindingPriorityRankings([]);
        setFindingPrioritySourceKey("");
        setFindingPrioritySummary("");
        setFindingPrioritySavedAt("");
      }
    } catch {
      setFindingPriorityRankings([]);
      setFindingPrioritySourceKey("");
      setFindingPrioritySummary("");
      setFindingPrioritySavedAt("");
    }
  }, [findingPriorityKey, findingPrioritySourceKey]);
  const currentFindingPriorityRankings = findingPrioritySourceKey === findingPriorityKey ? findingPriorityRankings : [];
  const findingPriorityById = new Map(currentFindingPriorityRankings.map((item) => [item.finding_id, item]));
  const orderedFilteredFindings = currentFindingPriorityRankings.length
    ? [...filteredFindings].sort((a, b) => (findingPriorityById.get(a.id)?.rank ?? Number.MAX_SAFE_INTEGER) - (findingPriorityById.get(b.id)?.rank ?? Number.MAX_SAFE_INTEGER))
    : filteredFindings;
  const topFindingPriority = [...currentFindingPriorityRankings].sort((a, b) => a.rank - b.rank)[0] ?? null;
  const topPrioritizedFinding = topFindingPriority ? filteredFindings.find((item) => item.id === topFindingPriority.finding_id) ?? null : null;
  const findingsPageCount = Math.max(1, Math.ceil(filteredFindings.length / findingsPageSize));
  const currentFindingsPage = Math.min(findingPage, findingsPageCount);
  const paginatedFindings = orderedFilteredFindings.slice((currentFindingsPage - 1) * findingsPageSize, currentFindingsPage * findingsPageSize);
  const selectedFinding = findings.find((item) => item.id === selectedFindingId);
  const autoFixFinding = findings.find((item) => item.id === autoFixFindingId);
  const repositoryEvidenceFinding = findings.find((item) => item.id === repositoryEvidenceModalId);
  const solvedFindings = findings.filter((item) => item.retest_status === "passed").length;
  useEffect(() => {
    const requestedFinding = new URLSearchParams(window.location.search).get("finding");
    if (requestedFinding && findings.some((item) => item.id === requestedFinding)) {
      setSection("Vulnerability Findings");
      setSelectedFindingId(requestedFinding);
    }
  }, [findings]);
  const selectedAssessmentTarget = targets.find((item) => item.id === assessmentTargetId)
    ?? (registered?.id === assessmentTargetId ? registered : null);
  const processingPercent = processingPhase === "upload" ? 35 : processingPhase === "analysis" ? 78 : 100;
  const processingFindings = findings.filter((item) => item.scan_id === processingScanId);
  const reportSeverities = ["Critical", "High", "Medium", "Low", "Informational"];
  const reportSeverityCounts = Object.fromEntries(reportSeverities.map((severity) => [severity, processingFindings.filter((item) => {
    const scannerLabel = item.scanner_severity.toLowerCase();
    return severity === "Informational" ? scannerLabel === "info" || scannerLabel === "informational" : scannerLabel === severity.toLowerCase();
  }).length])) as Record<string, number>;
  const reportMaxSeverityCount = Math.max(1, ...Object.values(reportSeverityCounts));
  const aiReviewedReportFindings = processingFindings.filter((item) => Boolean(item.ai_analysis?.result));
  const aiAnalyzedFindings = findings.filter((item) => Boolean(item.ai_analysis?.result));
  const aiPendingFindings = findings.filter((item) => !item.ai_analysis?.result);
  const aiReviewQueue = [...findings].sort((a, b) => Number(Boolean(b.ai_analysis?.result)) - Number(Boolean(a.ai_analysis?.result)));
  const aiReviewQuery = aiReviewSearch.trim().toLowerCase();
  const filteredAiReviewQueue = aiReviewQueue.filter((item) => {
    const scan = scans.find((row) => row.id === item.scan_id);
    const email = (item.uploaded_by_email || (scan ? uploaderEmail(scan) : "")).toLowerCase();
    const surname = (item.uploaded_by_surname || (scan ? uploaderName(scan) : "Unknown")).toLowerCase();
    const matchesUploader = aiReviewUploaderFilter === "all"
      || (aiReviewUploaderFilter === "mine" ? Boolean(userEmail && email === userEmail.toLowerCase()) || (!email && Boolean(userSurname) && surname === userSurname.toLowerCase()) : aiReviewUploaderFilter === "unknown" ? !email && surname === "unknown" : aiReviewUploaderFilter.startsWith("legacy:") ? !email && surname === aiReviewUploaderFilter.slice("legacy:".length).toLowerCase() : email === aiReviewUploaderFilter.toLowerCase());
    const searchable = `${item.title} ${item.category} ${item.url} ${email} ${surname} ${item.ai_analysis?.result?.explanation ?? ""}`.toLowerCase();
    return matchesUploader && (!aiReviewQuery || searchable.includes(aiReviewQuery));
  });
  const aiReviewPageCount = Math.max(1, Math.ceil(filteredAiReviewQueue.length / aiReviewPageSize));
  const currentAiReviewPage = Math.min(aiReviewPage, aiReviewPageCount);
  const paginatedAiReviewQueue = filteredAiReviewQueue.slice((currentAiReviewPage - 1) * aiReviewPageSize, currentAiReviewPage * aiReviewPageSize);
  const aiRiskOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, informational: 4, info: 4 };
  const aiHighlightFinding = [...aiReviewedReportFindings].sort((a, b) => (aiRiskOrder[a.ai_analysis?.result.suggested_severity.toLowerCase() ?? ""] ?? 5) - (aiRiskOrder[b.ai_analysis?.result.suggested_severity.toLowerCase() ?? ""] ?? 5))[0];
  const titles: Record<string, string> = {
    Dashboard: "Overview",
    "New Assessment": "Upload ZAP report",
    "Assessment Progress": "Preparing your review",
    Assessments: "Reports",
    "Vulnerability Findings": "Findings",
    "AI Review": "AI review",
    "Pentest activity": "Pentest activity",
    Settings: "Settings",
  };
  const pageTitle = section === "Settings" && settingsView === "AI provider" ? "AI settings" : titles[section];
  const services = [
    { name: "App service", key: "api", icon: IconActivity },
    { name: "Database", key: "database", icon: IconDatabase },
    { name: "ZAP reports", key: "zap", icon: IconRadar },
    { name: "AI", key: "ai", icon: IconBrain },
  ];

  function assessmentTable(rows: Scan[], compact = false) {
    if (rows.length === 0) {
      return (
        <section className="panel empty-state"><GridBackground />
          <div className="empty-icon"><IconListDetails /></div>
          <h2>{scans.length ? "No reports match these filters" : "No reports yet"}</h2>
          <p>{scans.length ? "Clear the status filter or search another target." : "Upload an OWASP ZAP JSON report to get started."}</p>
          {!scans.length && <button className="primary" onClick={startNewAssessment}><IconPlus size={16} /> Upload ZAP report</button>}
        </section>
      );
    }
    return (
      <div className="table-scroll">
        <table className={`data-table assessment-table${compact ? " compact" : ""}`}>
          <caption className="sr-only">Report history and review actions</caption>
          <thead><tr><th scope="col">Website</th><th scope="col">Uploaded by</th><th scope="col">Date</th><th scope="col">Status</th><th scope="col">Findings</th>{!compact && <><th scope="col">High risk</th><th scope="col">AI</th><th scope="col">Review</th></>}<th scope="col">Actions</th></tr></thead>
          <tbody>{rows.map((scan) => {
            const info = targetFor(scan);
            const summary = statsFor(scan);
            return <tr key={scan.id}>
              <td><b>{info?.name ?? "Registered target"}</b><small>{info?.url ? new URL(info.url).hostname : scan.source}</small></td>
              <td><b>{uploaderName(scan)}</b><small>{uploaderContact(scan)}</small></td>
              <td>{new Date(scan.created_at).toLocaleDateString()}</td>
              <td><span className={`pill ${summary.status.toLowerCase().replaceAll(" ", "-")}`}><i />{summary.status}</span></td>
              <td>{scan.findings_count}</td>
              {!compact && <><td>{summary.criticalHigh}</td><td><span className={`ai-state ${summary.aiStatus === "Complete" ? "complete" : summary.aiStatus === "Unavailable" ? "unavailable" : ""}`}>{summary.aiStatus}</span></td><td>{summary.needsReview ? `${summary.needsReview} need review` : "Reviewed"}</td></>}
              <td><div className="row-actions"><button className="table-action" onClick={() => { setFindingPage(1); setFindingScanFilter(scan.id); setFindingPathFilter(""); setIssueUploaderFilter(uploaderFilterValue(scan)); setSection("Vulnerability Findings"); }}>Findings</button><a className="table-action" href={`${API}/reports/${scan.id}/pdf`} target="_blank" rel="noreferrer">PDF</a><button className="table-action delete-report-action" aria-label={`Delete report uploaded by ${uploaderName(scan)}`} onClick={() => { setDeleteAuditTarget(scan); setClearAuditConfirmText(""); }}>Delete</button></div></td>
            </tr>;
          })}</tbody>
        </table>
      </div>
    );
  }

  function renderFindingCard(item: Finding) {
    const ai = item.ai_analysis?.result;
    const scan = scans.find((candidate) => candidate.id === item.scan_id);
    const findingTarget = scan ? targetFor(scan) : null;
    const uploader = item.uploaded_by_surname || (scan ? uploaderName(scan) : "Unknown");
    const severity = item.severity_override || ai?.suggested_severity || item.scanner_severity;
    const context = item.repository_context;
    const repositoryName = context?.repository_identity || item.repository_identity || githubConnection.repository_identity || "earljonas/contnental-gym";
    const files = context?.files || [];
    let affectedPath = "";
    let affectedHost = "";
    try { const parsedUrl = new URL(item.url); affectedPath = parsedUrl.pathname.toLowerCase(); affectedHost = parsedUrl.hostname.toLowerCase().replace(/\.$/, ""); } catch { /* Keep malformed historical URLs displayable. */ }
    const staticAsset = Boolean(context?.static_artifact) || /\.(?:woff2?|ttf|otf|eot|js|mjs|css|png|svg|ico|map)$/i.test(affectedPath) || affectedPath.includes("/_next/static/");
    const approvedHosts = [findingTarget?.url, ...(findingTarget?.approved_domains ?? [])].flatMap((value) => {
      if (!value) return [];
      try { return [new URL(value.includes("://") ? value : `https://${value}`).hostname.toLowerCase().replace(/\.$/, "")]; } catch { return []; }
    });
    const deploymentApproved = ["production", "preview"].includes(context?.deployment_environment || "") || Boolean(affectedHost && approvedHosts.includes(affectedHost));
    const matched = ["matched", "partial", "verified"].includes((context?.repository_status || item.repository_status || "").toLowerCase()) || (staticAsset && deploymentApproved);
    const statusLabel = staticAsset && deploymentApproved && !files.length ? "Approved static asset" : matched ? (context?.context_status === "PARTIAL" ? "Matched · partial context" : "Matched") : "UNVERIFIED repository";
    const rawRemediation = ai?.primary_recommendation?.summary || ai?.remediation || item.remediation;
    const remediation = rawRemediation ? plainText(rawRemediation) : "";
    const created = item.created_at ? new Date(item.created_at).toLocaleString() : "date unavailable";
    const localMeta = findingActionMeta[item.id];
    const snoozed = localMeta?.snoozed_until && new Date(localMeta.snoozed_until).getTime() > Date.now();
    return <article className="panel finding-card finding-detail-clean" key={item.id}>
      <header className="finding-detail-header"><div className="finding-detail-title"><span className="eyebrow">FINDING · {item.category}</span><h2>{item.title}</h2><div className="finding-detail-chips"><span className={severityChipClass(severity)}>{displaySeverityLabel(severity)}</span><span className={`decision ${item.verification}`}>{item.verification === "needs_review" ? "To review" : item.verification === "rejected" ? "Not an issue" : "Confirmed"}</span><span className="decision">{item.lifecycle_status || "Detected"}</span>{snoozed && <span className="decision">Snoozed</span>}</div><p>We found 1 issue · Last detected {created} · Uploaded by {uploader}</p><a className="finding-url" href={item.url} target="_blank" rel="noreferrer">{item.url}</a></div>{findingActionsMenu(item)}</header>
      {localMeta?.task && <p className="finding-local-task"><b>Task:</b> {localMeta.task}</p>}
      <div className="finding-detail-grid">
        <div className="finding-detail-main">
          <section className="finding-detail-section"><div className="finding-detail-section-heading"><div><div className="eyebrow">AI REVIEW · GROQ</div><h3>What Groq found</h3></div>{ai?.evidence_sources?.length ? <div className="finding-source-chips" aria-label="Sources reviewed by Groq">{ai.evidence_sources.map((source) => <span key={source}>{source}</span>)}</div> : null}</div><p>{ai ? plainText(ai.explanation) || "Groq did not provide an explanation for this finding." : "Groq has not reviewed this finding yet."}</p>{ai?.why_it_matters && <details className="finding-more-context"><summary>Why this matters</summary><p>{plainText(ai.why_it_matters)}</p>{ai.possible_impact && <p><b>Possible impact:</b> {plainText(ai.possible_impact)}</p>}</details>}{ai?.reasoning && <details className="finding-more-context"><summary>How Groq matched the evidence</summary><p>{plainText(ai.reasoning)}</p>{ai.evidence_reasoning && <p>{plainText(ai.evidence_reasoning)}</p>}</details>}</section>
          <section className="finding-detail-section"><div className="finding-detail-section-heading"><div><div className="eyebrow">REMEDIATION</div><h3>{ai?.fix_status === "NO_FIX" ? "No fix applies" : ai?.fix_status === "UNVERIFIED" ? "Fix needs more evidence" : "AI fix proposal"}</h3></div><button type="button" className="primary" disabled={aiRunningIds.includes(item.id)} onClick={() => { setAutoFixView("autofix"); setAutoFixFindingId(item.id); if (!ai && !DEMO_MODE) void analyzeFinding(item); }}>{aiRunningIds.includes(item.id) ? "Generating…" : ai ? "View AutoFix" : "Generate AI fix"}</button></div>{ai?.fix_status === "UNVERIFIED" ? <p className="finding-unverified-note">{remediation || "Groq could not verify a safe, repository-specific fix from the available evidence. Review the evidence before making a change."}</p> : remediation ? <p>{remediation}</p> : <p>{ai?.fix_status === "NO_FIX" ? "Groq assessed this as informational; no change is recommended." : ai ? "Groq did not return a fix proposal." : "Generate a Groq review to get a finding-specific fix proposal."}</p>}{ai?.fix_status && <small className="fix-status-note not-verified">AI proposal · {ai.fix_status === "NOT_VERIFIED" ? "Human review required" : ai.fix_status}</small>}{aiError && <details className="finding-ai-error" open><summary>Why Groq could not answer</summary><p>{aiError}</p></details>}</section>
          {ai && <section className="finding-detail-section human-check-section"><div className="eyebrow">CHECK IT YOURSELF</div><h3>Human verification steps</h3>{ai.verification_steps?.length ? ai.verification_steps.map((step, index) => <article className="human-verification-step" key={`${step.tool}-${index}`}><b>{step.tool}{step.where ? ` · ${step.where}` : ""}</b><ol>{step.steps.map((line, lineIndex) => <li key={lineIndex}>{plainText(line)}</li>)}</ol>{step.expected_result && <p><b>What to look for:</b> {plainText(step.expected_result)}</p>}</article>) : <p>Groq did not provide a specific verification procedure. Do not confirm this finding until a reviewer checks it in the browser or the target application.</p>}</section>}
          <section className="finding-detail-section"><div className="eyebrow">REPOSITORY CODE EVIDENCE</div><div className="repository-evidence-heading"><b>Repository: {repositoryName}</b><span className={`repository-match-status ${matched || (staticAsset && deploymentApproved) ? "matched" : "unverified"}`}>{statusLabel}</span></div>{(context?.branch || item.repository_branch || githubConnection.branch || context?.commit_sha || item.repository_commit) && <p className="repository-evidence-meta">Branch: {context?.branch || item.repository_branch || githubConnection.branch || "unknown"} · Commit: <code>{context?.commit_sha || item.repository_commit || githubConnection.commit_sha || "not pinned"}</code></p>}{staticAsset && deploymentApproved && !files.length ? <p className="repository-static-note">Static build asset served by the approved deployment. Cache and response-header behavior comes from hosting or framework configuration; there is no source file for this generated asset.</p> : context?.error && <p className="repository-evidence-error">{context.error}</p>}{files.length > 0 && <p className="repository-evidence-meta">{files.length} numbered source {files.length === 1 ? "excerpt" : "excerpts"} loaded.</p>}{!files.length && !staticAsset && <p className="repository-evidence-meta">{repositoryEvidenceLoadingIds.includes(item.id) ? "Loading numbered source excerpts…" : "Numbered source excerpts are not loaded yet."}</p>}{(files.length > 0 || (githubConnection.status === "connected" && !staticAsset)) && <button type="button" className="secondary repository-evidence-open" onClick={() => openRepositoryEvidence(item)}>{files.length ? "View code evidence" : repositoryEvidenceLoadingIds.includes(item.id) ? "Loading code evidence…" : "Load code evidence"}</button>}{repositoryEvidenceErrors[item.id] && <p className="repository-evidence-error" role="alert">{repositoryEvidenceErrors[item.id]}</p>}</section>
        </div>
        <aside className="finding-detail-side"><section className="finding-detail-section"><div className="finding-detail-section-heading"><div><div className="eyebrow">SCAN REPORT</div><h3>ZAP observation</h3></div><span className={severityChipClass(severity)}>{displaySeverityLabel(severity)}</span></div><p className="finding-evidence-brief">{item.classification?.cwe ? `CWE ${String(item.classification.cwe)}` : item.category} · {item.scanner_severity} · {item.url}</p><details className="finding-more-context"><summary>Read original report evidence</summary><p>{plainText(item.evidence || item.description) || "The report contains no additional evidence text."}</p>{item.remediation && <p><b>ZAP suggested:</b> {plainText(item.remediation)}</p>}</details></section><section className="finding-detail-section"><div className="eyebrow">ASSESSOR REVIEW</div><p>{item.assessor_comment || "Add a note about your verification."}</p><label className="comment-label"><span className="sr-only">Your note</span><textarea rows={3} value={item.assessor_comment} onChange={(event) => setFindings((rows) => rows.map((row) => row.id === item.id ? { ...row, assessor_comment: event.target.value } : row))} placeholder="What did you check? Is the finding real?" /></label><div className="finding-lifecycle">Lifecycle: {item.lifecycle_status || "Detected"}{item.retest_status === "passed" ? " · Retest passed" : item.retest_status === "failed" ? " · Retest failed" : ""}</div></section></aside>
      </div>
      <div className="decision-actions"><span className="ai-auto-status">{ai ? "AI suggestion · human decision required" : "AI review not run"}</span><button className="secondary" onClick={() => void decideFinding(item, "needs_review")}>Decide later</button><button className="secondary" onClick={() => void decideFinding(item, "rejected")}>Not an issue</button><button className="primary" disabled={!ai} title={!ai ? "Run an AI review before confirming" : "Confirm after checking the evidence"} onClick={() => void decideFinding(item, "confirmed")}>Confirm</button></div>
    </article>;
  }

  if (authLoading) return <main className="signin-page"><div className="signin-main" aria-live="polite"><Logo className="signin-logo" title="Pentest Workbench" /><h1 className="signin-title">Signing you in</h1><div className="signin-loader" /></div></main>;

  if (!authenticated) return <main className="signin-page">
    <div className="signin-main">
      <Logo className="signin-logo" title="Pentest Workbench" />
      <h1 className="signin-title">Sign in</h1>
      {!authConfigured && <p className="signin-error" role="alert">GitHub sign-in is not configured yet.</p>}
      {loginError && <p className="signin-error" role="alert">{loginError}</p>}
      <button className="signin-btn" type="button" disabled={!authConfigured} onClick={() => window.location.assign("/api/auth/github/start")}>
        <IconBrandGithub size={20} aria-hidden="true" />
        Continue with GitHub
      </button>
      <p className="signin-note">Use your GitHub account to sign in. Repository access is checked after authentication.</p>
    </div>
  </main>;

  return <div className="shell">
    {mobileNav && <button className="nav-backdrop" aria-label="Close navigation" onClick={() => setMobileNav(false)} />}
    <aside className={`sidebar ${mobileNav ? "mobile-open" : ""}`}>
      <div className="brand"><Logo className="brandmark" title="Pentest Workbench" /><div><b>PENTEST WORKBENCH</b><small>WEB SECURITY ASSESSMENT</small></div><button className="mobileclose" aria-label="Close navigation" onClick={() => setMobileNav(false)}><IconX size={18} /></button></div>
      <div className="workspace-label">WORKSPACE</div>
      <nav aria-label="Workspace navigation">{nav.map((item) => <button key={item.label} aria-label={item.name ?? item.label} title={item.name ?? item.label} onClick={() => { if (item.label === "Settings") setSettingsView("Target & scope"); setSection(item.label); setMobileNav(false); }} className={section === item.label || (section === "New Assessment" && item.label === "Assessments") ? "nav active" : "nav"}><item.icon size={18} strokeWidth={1.7} /><span>{item.name ?? item.label}</span>{item.label === "Vulnerability Findings" && <em>{findingsToReview}</em>}</button>)}</nav>
      <div className="sidebottom"><a className="github-link" href="https://github.com/Cevastien/Web-Assessment-Workbench" target="_blank" rel="noreferrer" aria-label="Open our GitHub repository" title="GitHub"><IconBrandGithub size={20} strokeWidth={1.8} /></a><button className="auth-logout" onClick={() => void signOut()} title="Sign out" aria-label="Sign out"><IconLogout size={16} /><span>Sign out</span></button></div>
    </aside>

    <main><header className="topbar"><button className="mobilemenu" aria-label="Open navigation" onClick={() => setMobileNav(true)}><IconMenu2 size={18} /></button><div className="crumb">{pageTitle}</div></header>
      <div className="content">
        {section !== "Assessment Progress" && <div className="pagehead"><div><div className="eyebrow">WEBSITE SECURITY REVIEW</div><h1>{pageTitle}</h1><p>{section === "Settings" && settingsView === "AI provider" ? "Manage the Groq key used for AI finding reviews." : section === "AI Review" ? "Read AI explanations and check findings before confirming them." : section === "Dashboard" ? "See what needs attention." : section === "New Assessment" ? "Upload a ZAP report for an authorized website." : section === "Vulnerability Findings" ? "Review findings from uploaded ZAP reports." : section === "Assessments" ? "View, download, and remove uploaded ZAP reports." : section === "Pentest activity" ? "See who uploaded reports and which pentests are complete." : "Manage your website and AI settings."}</p></div>{section !== "New Assessment" && section !== "Pentest activity" && section !== "AI Review" && !(section === "Settings" && settingsView === "AI provider") && <Button variant="primary" className="page-action" onClick={section === "Settings" ? openRegisterForm : startNewAssessment}><IconPlus size={18} />{section === "Settings" ? "Add website" : "Upload ZAP report"}</Button>}</div>}
        {notice && <div className={`notice${noticeError ? " error" : ""}`} role={noticeError ? "alert" : "status"}><span>{notice}</span><button className="notice-close" aria-label="Dismiss message" onClick={() => { setNotice(""); setNoticeError(false); }}><IconX size={15} /></button></div>}

        {section === "Dashboard" && <>
          <div className="stat-grid dashboard-stats">
            <article className="stat"><div>REPORTS <IconListDetails size={17} /></div><strong>{assessmentCounts.all}</strong></article>
            <article className="stat"><div>TO REVIEW <IconAlertTriangle size={17} /></div><strong>{findingsToReview}</strong></article>
            <article className="stat"><div>SOLVED <IconCircleCheck size={17} /></div><strong>{solvedFindings}</strong></article>
          </div>
          <div className="sectionrow assessment-toolbar"><div><h2>Recent reports</h2></div><button className="textbutton" onClick={() => setSection("Assessments")}>See all <IconChevronRight size={15} /></button></div>
          <div className="table-tools"><InputGroup className="table-search-field"><InputGroupInput ref={assessmentSearchRef} type="search" aria-label="Search websites or reports" value={assessmentSearch} onChange={(event) => setAssessmentSearch(event.target.value)} placeholder="Search websites or reports" /><InputGroupAddon><IconSearch size={16} /></InputGroupAddon><InputGroupAddon align="inline-end" aria-label={`Keyboard shortcut ${shortcutModifier} K`}><Kbd>{shortcutModifier}</Kbd><Kbd>K</Kbd></InputGroupAddon></InputGroup>{uploaderFilterControl(uploaderFilter, setUploaderFilter)}<span className="result-count">{filteredAssessments.length} reports</span></div>
          {assessmentTable(filteredAssessments, true)}
        </>}

        {section === "Pentest activity" && <>
          <div className="stat-grid dashboard-stats activity-stats">
            <article className="stat"><div>SEVERITY MIX <IconAlertTriangle size={17} /></div><strong className="severity-mix-stat">{["Critical", "High", "Medium", "Low"].map((severity) => <span key={severity} className={`severity-mix-item ${severity.toLowerCase()}`}>{severity[0]} {findings.filter((item) => (item.ai_analysis?.result?.suggested_severity ?? item.risk_level ?? item.scanner_severity).toLowerCase() === severity.toLowerCase()).length}</span>)}</strong></article>
            <article className="stat"><div>NEW <IconListDetails size={17} /></div><strong>{findings.filter((item) => !item.ai_analysis && item.verification === "needs_review").length}</strong></article>
            <article className="stat"><div>NEEDS REVIEW <IconUsers size={17} /></div><strong>{findings.filter((item) => item.verification === "needs_review").length}</strong></article>
            <article className="stat"><div>VERIFIED / SOLVED <IconCircleCheck size={17} /></div><strong>{findings.filter((item) => item.verification === "confirmed" || item.retest_status === "passed").length}</strong></article>
          </div>
          <section className="panel activity-intro"><div className="eyebrow">TEAM PENTEST ACTIVITY</div><h2>Compare, track, and choose</h2><p>Start the work timer when you begin assessing a finding; stop it when you pause. Confirm findings in Findings, then select up to two types per uploader for the presentation.</p></section>
          {currentEffortTimer && <div className="active-effort-banner"><span><b>Work timer running:</b> {currentEffortTimer.finding_title}</span><button className="secondary" disabled={activityActionBusy !== ""} onClick={() => currentEffortTimer.finding_id && void setEffortTimer(currentEffortTimer.finding_id, "stop")}>Stop work timer</button></div>}
          <div className="sectionrow activity-toolbar"><div><h2>Vulnerability assessment</h2><p>Use Findings to compare duplicates and Groq workload priorities.</p></div><div className="activity-filter-tools">{uploaderFilterControl(uploaderFilter, (value) => { setActivityPage(1); setUploaderFilter(value); })}<span className="result-count">{visiblePresentationCandidates.length} types</span></div></div>
          <div className="sectionrow activity-history-heading"><div><h2>Final presentation pool</h2><p>Choose two confirmed vulnerability types per uploader.</p></div><span className="result-count">{finalPresentationPool.length} selected</span></div>
          {finalPresentationPool.length ? <div className="final-pool-grid">{finalPresentationPool.map((candidate) => <article className="panel final-pool-card" key={candidate.key}><div className="final-pool-card-head"><IconCircleCheck size={18} /><div><b>{candidate.title}</b><span>{candidate.ownerSurname} · {candidate.instances.length} report finding{candidate.instances.length === 1 ? "" : "s"}</span></div></div><span className="final-pick-count">{selectionCountByOwner.get(candidate.ownerKey) ?? 0} / 2</span></article>)}</div> : <p className="activity-empty-note">No vulnerabilities selected yet. Choose from the confirmed findings below.</p>}
          <div className="sectionrow activity-history-heading"><div><h2>Review and choose</h2><p>Compare repository evidence, risk, duplicates, and the team’s work before choosing the final presentation findings.</p></div></div>
          {visiblePresentationCandidates.length ? <div className="evidence-list">{visiblePresentationCandidates.map((candidate) => {
            const firstInstance = candidate.instances[0];
            const confirmed = candidate.confirmedInstances.length > 0;
            const selected = Boolean(latestPresentationSelection.get(candidate.key));
            const selectedCount = selectionCountByOwner.get(candidate.ownerKey) ?? 0;
            const knownUploader = !candidate.ownerKey.startsWith("unknown:");
            const timerActive = Boolean(currentEffortTimer && candidate.instances.some(({ finding }) => finding.id === currentEffortTimer?.finding_id));
            const effortSeconds = candidate.instances.reduce((total, { finding }) => total + (effortByFinding.get(finding.id) ?? 0), 0);
            const difficulty = estimatedDifficulty(firstInstance.finding);
            const reportCount = new Set(candidate.instances.map(({ scan }) => scan.id)).size;
            const selectionFinding = candidate.confirmedInstances[0]?.finding ?? firstInstance.finding;
            const target = targetFor(firstInstance.scan);
            const aiResult = firstInstance.finding.ai_analysis?.result;
            const duplicateUploaders = workloadMatchesForFinding(firstInstance.finding);
            const estimateMinutes = firstInstance.finding.estimated_fix_minutes ?? aiResult?.estimated_fix_minutes;
            const repositoryEvidence = firstInstance.finding.repository_context_status === "MATCHED" ? "Found" : firstInstance.finding.repository_context_status === "PARTIAL" ? "Partial" : "UNVERIFIED";
            return <article className="panel evidence-row vulnerability-activity-card" key={candidate.key}>
              <div className="evidence-main"><div><h3>{candidate.title}</h3><p>{target?.name === "Contnental" ? "Contnental Fitness Gym" : target?.name ?? "Assessment"} · {reportCount} report{reportCount === 1 ? "" : "s"}</p></div><span className={`decision ${confirmed ? "confirmed" : candidate.openInstances.length ? "needs_review" : "rejected"}`}>{firstInstance.finding.lifecycle_status ?? (confirmed ? "Human reviewed" : "Detected")}</span></div>
              <div className="activity-vulnerability-tags"><span className={severityChipClass(aiResult?.suggested_severity ?? firstInstance.finding.risk_level ?? firstInstance.finding.scanner_severity)}>{displaySeverityLabel(aiResult?.suggested_severity ?? firstInstance.finding.risk_level ?? firstInstance.finding.scanner_severity)}</span><span className="activity-type">{firstInstance.finding.security_category ?? firstInstance.finding.category}</span><span className={`decision ${firstInstance.finding.repository_status === "Matched" ? "confirmed" : "needs_review"}`}>{firstInstance.finding.repository_status ?? "UNVERIFIED repository"}</span><span className={`decision ${repositoryEvidence === "Found" ? "confirmed" : "needs_review"}`}>Repo evidence: {repositoryEvidence}</span>{duplicateUploaders.length > 0 && <span className="finding-duplicate-badge"><IconAlertTriangle size={12} />Also in {duplicateUploaders.map((uploader) => uploader.surname).join(", ")}</span>}</div>
              {aiResult?.reasoning && <p className="activity-risk-context">{aiResult.reasoning}</p>}
              <div className="vulnerability-activity-metrics"><div><b>UPLOADED BY</b><span>{candidate.ownerSurname}</span></div><div><b>HUMAN DIFFICULTY</b><span className={`difficulty-tag ${difficulty === "UNVERIFIED" ? "" : `difficulty-${difficulty.toLowerCase()}`}`}>{difficulty}</span></div><div><b>ESTIMATED / LOGGED</b><span>{estimateMinutes == null ? "UNVERIFIED" : `${estimateMinutes} min`} / {formatEffort(effortSeconds)}{timerActive && <i className="timer-live"> · running</i>}</span></div><div><b>FINDINGS / WORKFLOW</b><span>{candidate.instances.length} · {firstInstance.finding.lifecycle_status ?? "Detected"}</span></div></div>
              {firstInstance.finding.repository_commit && <p className="activity-repo-commit">contnental-gym · {firstInstance.finding.repository_branch || "main"} · {firstInstance.finding.repository_commit.slice(0, 12)}</p>}
              {aiResult?.primary_recommendation && <div className="activity-groq-recommendation"><b>Groq recommendation</b><p>{aiResult.primary_recommendation.summary}</p>{aiResult.primary_recommendation.file_path && <small>{aiResult.primary_recommendation.file_path}</small>}{aiResult.primary_recommendation.code && <pre>{aiResult.primary_recommendation.code}</pre>}{Boolean(aiResult.alternatives?.length) && <details><summary>Alternatives and trade-offs</summary>{aiResult.alternatives?.map((alternative, index) => <p key={index}><b>{alternative.option}:</b> {alternative.trade_offs}</p>)}</details>}{aiResult.verification?.steps?.length ? <p><b>Verify:</b> {aiResult.verification.steps.join(" · ")}</p> : null}{aiResult.limitations?.length ? <p><b>Limitations:</b> {aiResult.limitations.join(" · ")}</p> : null}</div>}
              <div className="vulnerability-activity-actions"><button className="secondary" disabled={activityActionBusy !== "" || (!timerActive && Boolean(currentEffortTimer))} onClick={() => void setEffortTimer(timerActive ? currentEffortTimer?.finding_id ?? firstInstance.finding.id : firstInstance.finding.id, timerActive ? "stop" : "start")}>{timerActive ? "Stop work timer" : activityActionBusy === `${firstInstance.finding.id}:start` ? "Starting…" : "Start work timer"}</button><button className={selected ? "secondary" : "primary"} disabled={activityActionBusy !== "" || (!selected && (!confirmed || !knownUploader || selectedCount >= 2))} onClick={() => void setFinalPresentationSelection(selectionFinding.id, !selected)}>{activityActionBusy === `${selectionFinding.id}:presentation` ? "Saving…" : selected ? "Remove from final pool" : !confirmed ? "Confirm before selecting" : !knownUploader ? "Uploader unknown" : selectedCount >= 2 ? "2 picks selected" : "Select for final"}</button></div>
            </article>;
          })}</div> : <section className="panel empty-state"><div className="empty-icon"><IconClipboardList /></div><h2>No vulnerability findings</h2><p>Import a ZAP JSON report to compare the team’s findings.</p><button className="primary" onClick={startNewAssessment}><IconUpload size={16} /> Import a report</button></section>}
          <div className="sectionrow activity-history-heading"><div><h2>Uploaded reports</h2><p>Who uploaded each ZAP report and how many findings it contains.</p></div><span className="result-count">{visibleScans.length} reports</span></div>
          {visibleScans.length ? <div className="table-scroll"><table className="data-table activity-table"><caption className="sr-only">Pentest uploads, vulnerability types, and completion status</caption><thead><tr><th>Target</th><th>Uploaded by</th><th>Uploaded</th><th>Vulnerability types</th><th>Review progress</th><th>Completion</th></tr></thead><tbody>{visibleScans.map((scan) => { const info = targetFor(scan); const rows = findingsFor(scan.id); const reviewed = rows.filter((item) => item.verification !== "needs_review").length; const types = [...new Set(rows.map((item) => item.category).filter(Boolean))]; return <tr key={scan.id}><td><b>{info?.name === "Contnental" ? "Contnental Fitness Gym" : info?.name ?? "Assessment"}</b><small>{info?.url ? new URL(info.url).hostname : scan.source}</small></td><td><b>{scan.uploaded_by_surname || "Unknown"}</b><small>{scan.uploaded_by_email || "Uploader not recorded"}</small></td><td>{new Date(scan.created_at).toLocaleString()}</td><td><div className="activity-chips">{types.length ? types.slice(0, 5).map((type) => <span className="activity-type" key={type}>{type}</span>) : <span className="muted">No findings</span>}{types.length > 5 && <span className="activity-type">+{types.length - 5}</span>}</div></td><td>{reviewed} / {rows.length} reviewed</td><td>{scan.pentest_completed_at ? <><span className="pill completed"><i />Completed</span><small>by {scan.pentest_completed_by_surname || "Unknown"} · {new Date(scan.pentest_completed_at).toLocaleDateString()}</small></> : reviewed === rows.length ? <button className="table-action" onClick={() => void completePentest(scan)}>Mark complete</button> : <span className="pill needs-review"><i />In progress</span>}</td></tr>; })}</tbody></table></div> : <p className="activity-empty-note">No uploaded reports for this uploader.</p>}
          <div className="sectionrow activity-history-heading"><div><h2>Recent activity</h2><p>Uploads, review decisions, work timers, and final-pool choices.</p></div><span className="result-count">{pentestActivityEvents.length} events</span></div>
          {pentestActivityEvents.length ? <><div className="table-scroll"><table className="data-table activity-events-table"><caption className="sr-only">Recent pentest uploads, reviews, effort timers, and presentation-pool choices</caption><thead><tr><th>Person</th><th>Activity</th><th>Target / vulnerability</th><th>Details</th><th>When</th></tr></thead><tbody>{paginatedPentestActivityEvents.map((event) => { const actionNames: Record<string, string> = { report_uploaded: "Uploaded ZAP report", finding_ai_reviewed: "Requested AI review", finding_reviewed: `Marked ${String(event.details.decision ?? "reviewed").replaceAll("_", " ")}`, pentest_completed: "Completed pentest", report_deleted: "Removed report", finding_effort_started: "Started work timer", finding_effort_stopped: "Stopped work timer", final_presentation_selected: "Selected final vulnerability", final_presentation_deselected: "Removed final vulnerability" }; const seconds = Number(event.details.duration_seconds ?? 0); return <tr key={event.id}><td><b>{event.user_surname}</b><small>{event.user_email}</small></td><td>{actionNames[event.action] ?? event.action}</td><td><b>{event.target_name === "Contnental" ? "Contnental Fitness Gym" : event.target_name || "Workspace"}</b>{event.finding_title && <small>{event.finding_title}</small>}</td><td>{event.action === "finding_effort_stopped" ? formatEffort(seconds) : event.action === "report_uploaded" ? `${String(event.details.findings_imported ?? 0)} findings · ${Array.isArray(event.details.vulnerability_types) ? event.details.vulnerability_types.slice(0, 3).join(", ") : ""}` : event.action === "finding_reviewed" ? String(event.details.risk ?? "") : event.action === "pentest_completed" ? `${String(event.details.findings_reviewed ?? 0)} findings reviewed` : event.action === "report_deleted" ? `${String(event.details.findings_deleted ?? 0)} findings removed` : event.action === "final_presentation_selected" ? `For ${String(event.details.owner_surname ?? "Unknown")} · max 2 per uploader` : event.action === "final_presentation_deselected" ? "Removed from final pool" : event.action === "finding_ai_reviewed" ? "Groq" : ""}</td><td>{event.created_at ? new Date(event.created_at).toLocaleString() : "—"}</td></tr>; })}</tbody></table></div><div className="pagination activity-pagination" aria-label="Recent activity pages"><div className="pagination-summary"><label className="pagination-page-size">Rows per page<select value={activityPageSize} onChange={(event) => { setActivityPageSize(Number(event.target.value)); setActivityPage(1); }} aria-label="Recent activity rows per page">{[10, 25, 50].map((size) => <option key={size} value={size}>{size}</option>)}</select></label><span>Showing {pentestActivityEvents.length ? (currentActivityPage - 1) * activityPageSize + 1 : 0}–{Math.min(currentActivityPage * activityPageSize, pentestActivityEvents.length)} of {pentestActivityEvents.length}</span></div><div className="pagination-controls"><button className="secondary" onClick={() => setActivityPage(Math.max(1, currentActivityPage - 1))} disabled={currentActivityPage === 1}><IconChevronLeft size={16} />Previous</button><span>Page {currentActivityPage} of {activityPageCount}</span><button className="secondary" onClick={() => setActivityPage(Math.min(activityPageCount, currentActivityPage + 1))} disabled={currentActivityPage === activityPageCount}>Next<IconChevronRight size={16} /></button></div></div></> : <p className="activity-empty-note">Uploads and review actions will appear here.</p>}
        </>}

        {section === "Assessment Progress" && <section className="panel assessment-progress">
          <div className="progress-header"><div className={`progress-icon ${processingPhase === "complete" ? "complete" : "loading"}`}><IconActivity size={21} /></div><div className="progress-title"><div className="eyebrow">ZAP REPORT</div><h2>{processingPhase === "upload" ? "Importing your report" : processingPhase === "analysis" ? "Preparing your results" : "Assessment summary"}</h2><p>{processingTargetName} · {processingFindings.length || processingFindingCount} findings</p></div><span className={`pill ${processingPhase === "complete" ? "completed" : "processing"}`}><i />{processingPhase === "complete" ? "Ready to review" : "Processing"}</span></div>
          {processingPhase !== "complete" && <><div className="progress-summary"><span>{processingPhase === "upload" ? "Importing your report" : "Preparing your summary"}</span><b>{processingPercent}%</b></div><div className="assessment-progress-bar" role="progressbar" aria-valuenow={processingPercent} aria-valuemin={0} aria-valuemax={100}><span className="indeterminate" style={{ width: `${processingPercent}%` }} /></div><div className="progress-steps"><div className="progress-step done"><span>✓</span><div><b>Report imported</b></div><em>Done</em></div><div className="progress-step active"><span>2</span><div><b>Preparing summary</b></div><em>Working</em></div></div><div className="progress-note">This uses your uploaded report. It does not start a new website scan. AI runs only when you ask it to review an issue.</div></>}
          {processingPhase === "complete" && <>
            <div className="report-severity-cards">{reportSeverities.map((severity) => <article className={`report-severity-card ${severity.toLowerCase()}`} key={severity}><strong>{reportSeverityCounts[severity]}</strong><span>{severity}</span></article>)}</div>
            <div className="report-summary-grid">
              <section className="report-summary-panel"><div className="eyebrow">ZAP SEVERITY DISTRIBUTION</div><h3>Findings by risk label</h3><div className="severity-chart" role="img" aria-label={reportSeverities.map((severity) => `${severity}: ${reportSeverityCounts[severity]}`).join(", ")}>
                {reportSeverities.map((severity) => { const count = reportSeverityCounts[severity]; const height = count ? Math.max((count / reportMaxSeverityCount) * 100, 6) : 0; return <div className="severity-chart-column" key={severity}><span>{count}</span><div className="severity-chart-track"><i className={severity.toLowerCase()} style={{ height: `${height}%` }} /></div><small>{severity === "Informational" ? "Info" : severity}</small></div>; })}
              </div></section>
              <section className="report-summary-panel ai-report-highlight"><div className="eyebrow">AI REVIEW SNAPSHOT</div>{aiHighlightFinding ? <><h3>{aiHighlightFinding.title}</h3><p>{aiHighlightFinding.ai_analysis?.result.explanation}</p><small>{aiReviewedReportFindings.length} of {processingFindings.length} findings analyzed · AI suggestions need your review</small></> : <><h3>{aiError ? "AI review unavailable" : "No AI review available yet"}</h3><p>{processingFindings.length ? "Your ZAP results are ready. Open an issue to retry its AI review." : "This report contains no in-scope findings."}</p></>}</section>
            </div>
            <p className="report-summary-note">Counts come from the uploaded ZAP report. No numeric risk score was included in this report.</p>
          </>}
          {aiError && processingPhase === "complete" && <div className="progress-ai-note">AI could not review every finding. The ZAP results are still available.</div>}
          <div className="result-actions"><button className="secondary" onClick={() => { setSection("Dashboard"); setProcessingScanId(""); setProcessingDataReady(false); }}>Dashboard</button><button className="primary progress-review" onClick={() => { setFindingPage(1); setFindingScanFilter(processingScanId); setFindingPathFilter(""); setSelectedFindingId(""); setSection("Vulnerability Findings"); setProcessingScanId(""); setProcessingDataReady(false); }} disabled={!processingScanId}>Review findings</button></div>
        </section>}

        {section === "New Assessment" && <>
          {targets.length > 1 && <label className="target-selector">Website<select value={registered?.id ?? ""} onChange={(event) => setRegistered(targets.find((item) => item.id === event.target.value) ?? null)}>{targets.map((item) => <option key={item.id} value={item.id}>{item.name} · {new URL(item.url).hostname}</option>)}</select></label>}
          {registered ? <>
            <section className="panel import-workflow"><div className="eyebrow">{registered.name}</div><h2>Upload a ZAP report</h2><p>Choose a report generated for <b>{new URL(registered.url).hostname}</b>. Only pages you approved are included. This does not scan your website.</p><label className="primary import-upload"><IconUpload size={17} />{busy ? "Importing…" : "Choose report"}<input type="file" accept=".json,application/json" disabled={busy} onChange={importZap} /></label><small className="import-help">AI suggestions are for guidance. You make the final decision.</small></section>
            <section className="workflow-steps" aria-label="What happens next"><div className="workflow-step current"><span>01</span><b>Upload report</b><small>Your saved report</small></div><div className="workflow-step"><span>02</span><b>Check website</b><small>Approved pages only</small></div><div className="workflow-step"><span>03</span><b>AI suggestions</b><small>Plain-language help</small></div><div className="workflow-step"><span>04</span><b>Your review</b><small>Confirm or dismiss</small></div><div className="workflow-step"><span>05</span><b>Report</b><small>Your decisions</small></div></section>
            <section className="panel selected-target"><IconGlobe size={18} /><div><b>{registered.name}</b><a href={registered.url} target="_blank" rel="noreferrer">{registered.url}</a></div><button className="textbutton" onClick={() => { setSection("Settings"); setSettingsView("Target & scope"); }}>Edit pages</button></section>
          </> : <section className="panel empty-state"><GridBackground /><div className="empty-icon"><IconGlobe /></div><h2>Add your website first</h2><p>Then upload its ZAP report.</p><button className="primary" onClick={openRegisterForm}><IconPlus size={16} /> Add website</button></section>}
        </>}

        {section === "Assessments" && <>
          <div className="assessment-controls"><div className="filter-tabs" aria-label="Filter assessments">{["All", "Processing", "Needs Review", "Completed", "Failed"].map((filter) => <button key={filter} className={assessmentFilter === filter ? "selected" : ""} onClick={() => setAssessmentFilter(filter)}>{filter}{filter === "All" ? ` (${assessmentCounts.all})` : ` (${filter === "Needs Review" ? assessmentCounts.needsReview : filter === "Processing" ? assessmentCounts.processing : filter === "Completed" ? assessmentCounts.completed : assessmentCounts.failed})`}</button>)}</div><InputGroup className="target-search-field"><InputGroupInput ref={assessmentSearchRef} type="search" aria-label="Search targets" value={assessmentSearch} onChange={(event) => setAssessmentSearch(event.target.value)} placeholder="Search target..." /><InputGroupAddon><IconSearch size={16} /></InputGroupAddon><InputGroupAddon align="inline-end" aria-label={`Keyboard shortcut ${shortcutModifier} K`}><Kbd>{shortcutModifier}</Kbd><Kbd>K</Kbd></InputGroupAddon></InputGroup>{uploaderFilterControl(uploaderFilter, setUploaderFilter)}</div>
          {assessmentTable(filteredAssessments)}
          <div className="table-footer">Showing {filteredAssessments.length} of {scans.length} reports</div>
        </>}

        {section === "Vulnerability Findings" && <>
          {!selectedFinding && <div className="finding-controls"><InputGroup className="finding-search-field"><InputGroupInput ref={findingSearchRef} type="search" aria-label="Search issues or pages" value={findingSearch} onChange={(event) => { setFindingPage(1); setFindingSearch(event.target.value); }} placeholder="Search issues or pages..." /><InputGroupAddon><IconSearch size={16} /></InputGroupAddon><InputGroupAddon align="inline-end" aria-label={`Keyboard shortcut ${shortcutModifier} K`}><Kbd>{shortcutModifier}</Kbd><Kbd>K</Kbd></InputGroupAddon></InputGroup>{uploaderFilterControl(issueUploaderFilter, (value) => { setFindingPage(1); setSelectedFindingId(""); setIssueUploaderFilter(value); }, "Uploaded by")}<FilterDropdown label="Filter by risk" value={findingSeverityFilter} icon={<IconFilter size={16} />} onChange={(value) => { setFindingPage(1); setFindingSeverityFilter(value); }} options={[{ label: "Any risk level", value: "Any risk level" }, ...["Critical", "High", "Medium", "Low", "Informational"].map((risk) => ({ label: risk, value: risk }))]} /><FilterDropdown label="Filter by review" value={findingReviewFilter} onChange={(value) => { setFindingPage(1); setFindingReviewFilter(value); }} options={[{ label: "Any status", value: "Any status" }, { label: "To review", value: "needs_review" }, { label: "Confirmed", value: "confirmed" }, { label: "Not an issue", value: "rejected" }]} /></div>}
          {!selectedFinding && (findingPathFilter || findingScanFilter) && <div className="finding-filter"><span>{findingScanFilter ? `Showing findings from ${scans.find((scan) => scan.id === findingScanFilter)?.source ?? "selected assessment"}` : `Showing findings for ${findingPathFilter}`}</span><button className="textbutton" onClick={() => { setFindingPage(1); setFindingPathFilter(""); setFindingScanFilter(""); }}>Clear assessment filter</button></div>}
          {!selectedFinding && openFindingsForFilter.length > 0 && (rankableFindings.length > 0 ? <section className="finding-priority-strip" aria-label="AI review priority"><div className="finding-priority-message"><div className="finding-priority-label"><IconBrain size={15} /> Groq review order</div>{topPrioritizedFinding && topFindingPriority ? <p><b>Start with {topPrioritizedFinding.title}</b> · {displaySeverityLabel(topPrioritizedFinding.scanner_severity)} · ~{topFindingPriority.estimated_minutes} min</p> : <p>Rank unique findings for this uploader.</p>}{topPrioritizedFinding && topFindingPriority && <details className="finding-priority-details"><summary>Why this finding?</summary><p>{topFindingPriority.rationale}</p><p><b>Safe first check:</b> {topFindingPriority.safe_first_check}</p><p>{findingPrioritySummary}</p></details>}{findingPriorityError && <p className="finding-priority-error" role="alert">{findingPriorityError}</p>}</div><div className="finding-priority-strip-actions">{topPrioritizedFinding && <button className="textbutton" onClick={() => { setFindingPage(1); setSelectedFindingId(topPrioritizedFinding.id); }}>Open first</button>}<button className="secondary finding-priority-button" disabled={findingPriorityBusy} onClick={() => void prioritizeFindingsWithGroq()}>{findingPriorityBusy ? "Ranking…" : topPrioritizedFinding ? "Re-rank" : "Rank with Groq"}</button></div></section> : <div className="finding-priority-empty" role="status"><div className="finding-priority-label"><IconBrain size={15} /> Groq review order</div><p>No unique findings to rank ({sharedOpenFindingsCount} shared).</p></div>)}
          {selectedFinding ? <><button type="button" className="secondary finding-back-button" onClick={() => setSelectedFindingId("")}><IconArrowLeft size={18} /> Back to findings</button>{renderFindingCard(selectedFinding)}</> : filteredFindings.length ? <>
            <div className="finding-table-heading"><div><h2>Findings</h2></div></div>
            <div className="table-scroll">
              <table className="data-table findings-table">
                <caption className="sr-only">Website findings and review status</caption>
                <thead><tr><th scope="col">Finding</th><th scope="col">Risk</th><th scope="col">Page or file</th><th scope="col">Review</th><th scope="col">Details</th></tr></thead>
                <tbody>{paginatedFindings.map((item) => {
                  const suggestedSeverity = item.ai_analysis?.result.suggested_severity;
                  const displaySeverity = item.severity_override || (suggestedSeverity && suggestedSeverity !== "unknown" ? suggestedSeverity : item.scanner_severity);
                  const displaySeverityText = displaySeverityLabel(displaySeverity);
                  const sourceScan = scans.find((scan) => scan.id === item.scan_id);
                  const owner = item.uploaded_by_surname || (sourceScan ? uploaderName(sourceScan) : "Unknown");
                  const ownerEmail = item.uploaded_by_email || sourceScan?.uploaded_by_email || (owner !== "Unknown" ? "Email not recorded" : "Uploader not recorded");
                  const duplicates = workloadMatchesForFinding(item);
                  return <tr key={item.id}>
                    <td><b title={item.title}>{item.title}</b><small title={`${item.category}${Boolean(item.classification.cwe) ? ` · CWE ${String(item.classification.cwe)}` : ""}`}>{item.category}{Boolean(item.classification.cwe) ? ` · CWE ${String(item.classification.cwe)}` : ""}</small><small className="finding-owner" title={ownerEmail}>Uploaded by {owner}</small><small className="finding-owner">{item.repository_context?.files?.[0]?.path || item.ai_analysis?.result?.exact_file_path || "Source file not matched"}{(item.estimated_fix_minutes ?? item.ai_analysis?.result?.estimated_fix_minutes) ? ` · ~${item.estimated_fix_minutes ?? item.ai_analysis?.result?.estimated_fix_minutes} min` : ""}</small>{duplicates.length > 0 && <small className="finding-duplicate-row"><span className="finding-duplicate-badge"><IconAlertTriangle size={12} />Shared</span><span>Also in: {duplicates.map((match) => `${match.surname} (${match.finding_count}) · ${match.state}`).join("; ")}</span></small>}</td>
                    <td><span className={severityChipClass(displaySeverity)}>{displaySeverityText}</span></td>
                    <td className="endpoint-cell" title={item.url}>{item.url}</td>
                    <td><span className={`decision ${item.verification}`}>{item.verification === "needs_review" ? "To review" : item.verification === "rejected" ? "Not an issue" : "Confirmed"}</span></td>
                    <td><div className="finding-row-actions"><button type="button" className="secondary finding-open-action" onClick={() => setSelectedFindingId(item.id)}>Open</button>{findingActionsMenu(item)}</div></td>
                  </tr>;
                })}</tbody>
              </table>
            </div>
            <div className="pagination" aria-label="Issue pages">
              <div className="pagination-summary">
                <label className="pagination-page-size">Rows per page
                  <select value={findingsPageSize} onChange={(event) => { setFindingsPageSize(Number(event.target.value)); setFindingPage(1); }} aria-label="Rows per page">
                    {[10, 25, 50, 100].map((size) => <option key={size} value={size}>{size}</option>)}
                  </select>
                </label>
                <span>Showing {(currentFindingsPage - 1) * findingsPageSize + 1}–{Math.min(currentFindingsPage * findingsPageSize, filteredFindings.length)} of {filteredFindings.length}</span>
              </div>
              <div className="pagination-controls">
                <button className="secondary" onClick={() => setFindingPage((page) => Math.max(1, page - 1))} disabled={currentFindingsPage === 1}><IconChevronLeft size={16} />Previous</button>
                <span>Page {currentFindingsPage} of {findingsPageCount}</span>
                <button className="secondary" onClick={() => setFindingPage((page) => Math.min(findingsPageCount, page + 1))} disabled={currentFindingsPage === findingsPageCount}>Next<IconChevronRight size={16} /></button>
              </div>
            </div>
          </> : <section className="panel empty-state"><GridBackground /><div className="empty-icon"><IconAlertTriangle /></div><h2>{findings.length ? "No issues match these filters" : "No issues yet"}</h2><p>{findings.length ? "Change or clear the filters to see more." : "Upload a ZAP report to see issues here."}</p>{!findings.length && <button className="primary" onClick={startNewAssessment}><IconUpload size={16} /> New report</button>}</section>}
        </>}

        {section === "AI Review" && <>
          <div className="stat-grid dashboard-stats ai-review-stats"><article className="stat"><div>REVIEWED BY AI <IconBrain size={17} /></div><strong>{aiAnalyzedFindings.length}</strong></article><article className="stat"><div>WAITING FOR AI <IconBrain size={17} /></div><strong>{aiPendingFindings.length}</strong></article><article className="stat"><div>NEEDS YOUR DECISION <IconAlertTriangle size={17} /></div><strong>{findings.filter((item) => item.ai_analysis?.result && item.verification === "needs_review").length}</strong></article></div>
          {!DEMO_MODE && health?.services?.ai?.status !== "configured" && <div className="ai-review-key-note"><p>Groq is not configured on the backend yet.</p><button className="textbutton" onClick={() => { setSettingsView("AI provider"); setSection("Settings"); }}>View Groq service status</button></div>}
          <div className="ai-review-controls"><InputGroup className="ai-review-search-field"><InputGroupInput type="search" aria-label="Search AI findings" value={aiReviewSearch} onChange={(event) => { setAiReviewPage(1); setAiReviewSearch(event.target.value); }} placeholder="Search findings..." /><InputGroupAddon><IconSearch size={16} /></InputGroupAddon></InputGroup>{uploaderFilterControl(aiReviewUploaderFilter, (value) => { setAiReviewPage(1); setAiReviewUploaderFilter(value); }, "Uploaded by")}<span className="result-count">{filteredAiReviewQueue.length} findings</span></div>
          {filteredAiReviewQueue.length ? <><div className="table-scroll ai-review-table-scroll"><table className="data-table ai-review-table"><caption className="sr-only">AI reviewed findings and assessor actions</caption><colgroup><col className="ai-col-finding" /><col className="ai-col-uploader" /><col className="ai-col-review" /><col className="ai-col-status" /><col className="ai-col-action" /></colgroup><thead><tr><th scope="col">Finding</th><th scope="col">Uploaded by</th><th scope="col">AI review</th><th scope="col">Assessor status</th><th scope="col">Actions</th></tr></thead><tbody>{paginatedAiReviewQueue.map((item) => { const scan = scans.find((row) => row.id === item.scan_id); const analysis = item.ai_analysis?.result; const uploader = item.uploaded_by_surname || (scan ? uploaderName(scan) : "Unknown"); const email = item.uploaded_by_email || (scan ? uploaderContact(scan) : "Uploader not recorded"); const severity = analysis?.suggested_severity ?? item.scanner_severity; const targetName = scan ? targetFor(scan)?.name ?? "Website" : "Website"; return <tr key={item.id}><td><b title={item.title}>{item.title}</b><small>{targetName} · {item.category}</small></td><td><b>{uploader}</b><small className="ai-review-uploader-email" title={email}>{email}</small></td><td>{analysis ? <><span className={severityChipClass(severity)}>{displaySeverityLabel(severity)}</span><small className="ai-review-explanation" title={analysis.explanation}>{analysis.explanation}</small></> : <span className="decision needs_review">Not reviewed by AI</span>}</td><td><span className={`decision ${item.verification}`}>{item.verification === "needs_review" ? "To review" : item.verification === "rejected" ? "Not an issue" : "Confirmed"}</span></td><td>{analysis ? <button className="table-action" onClick={() => { setFindingPage(1); setFindingScanFilter(item.scan_id); setFindingPathFilter(""); setSelectedFindingId(item.id); setSection("Vulnerability Findings"); }}>Review</button> : <button className="table-action" disabled={health?.services?.ai?.status !== "configured" || aiRunningIds.includes(item.id)} onClick={() => void analyzeFinding(item)}>{aiRunningIds.includes(item.id) ? "Reviewing…" : "Ask AI"}</button>}</td></tr>; })}</tbody></table></div><div className="pagination ai-review-pagination" aria-label="AI review pages"><div className="pagination-summary"><label className="pagination-page-size">Rows per page<select value={aiReviewPageSize} onChange={(event) => { setAiReviewPageSize(Number(event.target.value)); setAiReviewPage(1); }} aria-label="AI review rows per page">{[10, 25, 50, 100].map((size) => <option key={size} value={size}>{size}</option>)}</select></label><span>Showing {(currentAiReviewPage - 1) * aiReviewPageSize + 1}–{Math.min(currentAiReviewPage * aiReviewPageSize, filteredAiReviewQueue.length)} of {filteredAiReviewQueue.length}</span></div><div className="pagination-controls"><button className="secondary" onClick={() => setAiReviewPage((page) => Math.max(1, page - 1))} disabled={currentAiReviewPage === 1}><IconChevronLeft size={16} />Previous</button><span>Page {currentAiReviewPage} of {aiReviewPageCount}</span><button className="secondary" onClick={() => setAiReviewPage((page) => Math.min(aiReviewPageCount, page + 1))} disabled={currentAiReviewPage === aiReviewPageCount}>Next<IconChevronRight size={16} /></button></div></div></> : <section className="panel empty-state"><GridBackground /><div className="empty-icon"><IconBrain /></div><h2>{aiReviewQueue.length ? "No findings match these filters" : "No findings to review yet"}</h2><p>{aiReviewQueue.length ? "Change your search or uploader filter to see more." : "Upload a ZAP report to see AI explanations and review findings here."}</p>{!aiReviewQueue.length && <button className="primary" onClick={startNewAssessment}><IconUpload size={16} /> Upload ZAP report</button>}</section>}
        </>}

        {section === "Settings" && <>
          <div className="settings-tabs"><button className={settingsView === "Target & scope" ? "selected" : ""} onClick={() => setSettingsView("Target & scope")}>Website</button><button className={settingsView === "AI provider" ? "selected" : ""} onClick={() => setSettingsView("AI provider")}>AI keys</button><button className={settingsView === "Repository access" ? "selected" : ""} onClick={() => setSettingsView("Repository access")}>Repository access</button><button className={settingsView === "Connected services" ? "selected" : ""} onClick={() => setSettingsView("Connected services")}>Services</button><button className={settingsView === "Appearance" ? "selected" : ""} onClick={() => setSettingsView("Appearance")}>Appearance</button></div>
          {settingsView === "Repository access" && <section className="panel ai-provider-settings"><div className="eyebrow">TARGET REPOSITORY</div><h2>GitHub access</h2><p>Connect the account that can read the approved Contnental Gym repository. The access token stays encrypted in the backend and is never sent to Groq.</p><div className="service"><div><b>{githubConnection.status === "connected" ? githubConnection.github_login : githubConnection.status === "unverified" ? "UNVERIFIED repository" : "Not connected"}</b><small>{githubConnection.status === "connected" ? `${githubConnection.repository_identity} · ${githubConnection.branch} · ${githubConnection.commit_sha}` : githubConnection.detail ?? "Source context requires verified access to earljonas/contnental-gym on main."}</small></div><span className={`status ${githubConnection.status === "connected" ? "connected" : githubConnection.status === "unverified" ? "error" : "starting"}`}><i />{githubConnection.status === "connected" ? "Connected" : githubConnection.status === "unverified" ? "UNVERIFIED repository" : "Not connected"}</span></div><div className="btn-row">{githubConnection.status === "connected" ? <button type="button" className="secondary" disabled={githubBusy} onClick={() => void disconnectGithub()}>{githubBusy ? "Disconnecting…" : "Disconnect GitHub"}</button> : <button type="button" className="primary" disabled={!githubOAuthReady || githubBusy} onClick={() => window.location.assign("/api/auth/github/start")}>{githubOAuthReady ? "Connect GitHub" : "GitHub OAuth not configured"}</button>}<button type="button" className="secondary" onClick={() => void refreshGithubConnection()}>Refresh status</button></div>{githubError && <p className="groq-test-result error" role="alert">{githubError}</p>}</section>}
          {settingsView === "Appearance" && <section className="panel appearance-settings"><div className="eyebrow">DISPLAY</div><h2>Theme</h2><p>Choose light, dark, or match your device.</p><div className="theme-toggle" role="group" aria-label="Color theme">{(["light", "dark", "system"] as const).map((preference) => <button key={preference} type="button" className={themePreference === preference ? "selected" : ""} aria-pressed={themePreference === preference} onClick={() => chooseTheme(preference)}>{preference[0].toUpperCase() + preference.slice(1)}</button>)}</div></section>}
          {settingsView === "Target & scope" && <>
            {targets.length > 1 && <label className="target-selector">Selected target<select value={registered?.id ?? ""} onChange={(event) => setRegistered(targets.find((item) => item.id === event.target.value) ?? null)}>{targets.map((item) => <option key={item.id} value={item.id}>{item.name} · {new URL(item.url).hostname}</option>)}</select></label>}
            {registered ? <><section className="panel target-card"><div className="target-card-head"><div className="target-symbol"><img className="logo-avatar" src="/brand/continental-avatar.svg" alt="" /></div><div><h2>{registered.name}</h2><a href={registered.url} target="_blank" rel="noreferrer">{registered.url}</a></div><span className="status connected"><i />Authorization recorded</span></div><div className="target-details">{!DEMO_MODE && <div><b>CONTACT</b><span>{registered.owner_contact}</span></div>}{registered.application_description && <div><b>WEBSITE</b><span>{registered.application_description}</span></div>}{registered.repository_identity && <div><b>BOUND REPOSITORY</b><span>{registered.repository_identity} · {registered.repository_branch ?? "main"}</span></div>}{registered.approved_domains?.length ? <div><b>APPROVED DOMAINS</b><span>{registered.approved_domains.join(", ")}</span></div> : null}<div><b>PAGES TO CHECK</b><span>{registered.in_scope.join(", ")}</span></div>{registered.out_of_scope.length > 0 && <div><b>PAGES TO SKIP</b><span>{registered.out_of_scope.join(", ")}</span></div>}</div><div className="target-callout"><IconLock size={15} />Only the pages listed above are included. ZAP findings outside approved domains or registered scope are retained as UNVERIFIED.</div>{registered.testing_boundaries?.length ? <ul className="target-boundaries">{registered.testing_boundaries.map((boundary) => <li key={boundary}>{boundary}</li>)}</ul> : null}</section>
              </> : <section className="panel empty-state"><GridBackground /><div className="empty-icon"><IconGlobe /></div><h2>No websites added</h2><p>Add your website before uploading a report.</p><button className="primary" onClick={openRegisterForm}><IconPlus size={16} /> Add website</button></section>}
          </>}
          {settingsView === "Connected services" && <><div className="service-toolbar"><p>Status updates every 15 seconds.</p><button className="secondary" onClick={() => void refreshHealth()}><IconRefresh size={15} /> Refresh</button></div><div className="service-grid">{services.map((service) => { const value = health?.services[service.key]; return <article className="service" key={service.key}><service.icon size={18} /><div className="servicetext"><b>{service.name}</b><small>{value?.detail ?? "Checking connection…"}</small></div><span className={`status ${value?.status ?? "starting"}`}><i />{value?.status === "ready" ? "Ready for JSON Import" : value?.status ?? "starting"}</span></article>; })}</div><div className="footnote"><IconLock size={16} /><span>A green status means the service responded recently.</span></div></>}
          {settingsView === "AI provider" && <section className="panel ai-provider-settings"><div className="eyebrow">AI REVIEW SETTINGS</div><h2>Groq</h2><p>Groq runs on the backend with the server-side GROQ_API_KEY. This browser does not store the key.</p><div className="service"><div><b>Server connection</b><small>{health?.services?.ai?.detail ?? "Checking connection…"}</small></div><span className="status">{health?.services?.ai?.status ?? "starting"}</span></div><div className="btn-row"><button type="button" className="secondary" disabled={groqTestBusy} onClick={() => void testGroqConnection()}>{groqTestBusy ? "Checking Groq…" : "Check server connection"}</button><button type="button" className="primary" disabled={!aiSettingsReady || health?.services?.ai?.status !== "configured"} onClick={saveAiProviderSettings}>Save setup</button></div>{groqTestResult && <p className="groq-test-result success" role="status">{groqTestResult}</p>}{groqTestError && <p className="groq-test-result error" role="alert">{groqTestError}</p>}<div className="footnote groq-key-guide"><IconLock size={16} /><span>Add or update GROQ_API_KEY in the backend service environment. It is never sent to the browser.</span></div></section>}
        </>}
      </div>
    </main>

    {showForm && <div className="modal-backdrop" role="presentation">
      <form className={`modal ${formMode === "assessment" ? "assessment-modal" : ""}`} autoComplete="off" onSubmit={formMode === "assessment" ? submitAssessment : submit}>
        <div className="modalhead"><div><div className="eyebrow">{formMode === "assessment" ? "NEW ASSESSMENT" : "TARGET REGISTRATION"}</div><h2>{formMode === "assessment" ? "New report" : DEMO_MODE ? "Add a website URL" : "Add website details"}</h2></div><button type="button" className="close" aria-label="Close" onClick={() => { setShowForm(false); if (setupImportOpen) setSetupImportOpen(false); }}><IconX /></button></div>
        {formMode === "assessment" ? <p className="formintro">Choose a website and upload its ZAP report.</p> : DEMO_MODE ? <p className="formintro">Browser-only preview. This saves the URL on this device; it does not contact or validate the site.</p> : <p className="formintro">Add the website details and choose which pages to check.</p>}
        {formMode === "assessment" && targets.length > 0 && <label>Website<select value={assessmentTargetId} onChange={(event) => {
          const id = event.target.value;
          setAssessmentTargetId(id);
          const chosen = targets.find((row) => row.id === id);
          if (chosen) setTarget({ name: chosen.name, url: chosen.url, application_description: chosen.application_description, owner_contact: chosen.owner_contact, authorized: true, in_scope: chosen.in_scope.join("\n"), out_of_scope: chosen.out_of_scope.join("\n") });
          else setTarget({ name: "", url: "", application_description: "", owner_contact: "", authorized: false, in_scope: "", out_of_scope: "" });
        }}><option value="new">Register a new target</option>{targets.map((row) => <option key={row.id} value={row.id}>{row.name} · {new URL(row.url).hostname}</option>)}</select></label>}
        {formMode === "assessment" && selectedAssessmentTarget && <section className="assessment-target-summary"><img src="/brand/continental-avatar.svg" alt="" /><div><b>{selectedAssessmentTarget.name}</b><span>{selectedAssessmentTarget.url}</span><small>Pages to check: {selectedAssessmentTarget.in_scope.length}</small></div></section>}
        {(formMode === "target" || (formMode === "assessment" && !selectedAssessmentTarget)) && <>
          {formMode === "target" && !DEMO_MODE && <button type="button" className="textbutton" onClick={openRegisterForm}>Use saved website details</button>}
          {!DEMO_MODE && <><label>Target name<input required minLength={2} value={target.name} onChange={(event) => setTarget({ ...target, name: event.target.value })} placeholder="e.g. Gym website" autoComplete="organization" /></label><label>Application description <small>What is this website for?</small><textarea rows={2} maxLength={2000} value={target.application_description} onChange={(event) => setTarget({ ...target, application_description: event.target.value })} placeholder="e.g. Customer booking portal" /></label></>}
          <label>Website URL<input required type="url" value={target.url} onChange={(event) => setTarget({ ...target, url: event.target.value })} placeholder="https://example.org" autoComplete="url" /></label>
          {!DEMO_MODE && <><label>Your name or contact<input required value={target.owner_contact} onChange={(event) => setTarget({ ...target, owner_contact: event.target.value })} placeholder="Name or contact details" autoComplete="name" /></label><label>Pages to check <small>One web address per line.</small><textarea required rows={2} value={target.in_scope} onChange={(event) => setTarget({ ...target, in_scope: event.target.value })} placeholder="https://example.org/" /></label><label>Pages to skip <small>One per line</small><textarea rows={2} value={target.out_of_scope} onChange={(event) => setTarget({ ...target, out_of_scope: event.target.value })} placeholder="https://example.org/billing" /></label></>}
          <label className="check"><input type="checkbox" checked={target.authorized} onChange={(event) => setTarget({ ...target, authorized: event.target.checked })} />I have permission to check this website{DEMO_MODE ? "." : " and the pages listed above."}</label>
        </>}
        {formMode === "assessment" && <><section className="assessment-target-summary"><IconBrandGithub size={20} /><div><b>Repository context · {githubConnection.status === "connected" ? "Connected" : "UNVERIFIED repository"}</b><span>{githubConnection.status === "connected" ? `${githubConnection.repository_identity} · ${githubConnection.branch} · ${githubConnection.commit_sha}` : "Connect GitHub in Settings to attach verified source context to AI reviews."}</span></div>{githubConnection.status !== "connected" && <button type="button" className="textbutton" onClick={() => { setShowForm(false); setSection("Settings"); setSettingsView("Repository access"); }}>Manage</button>}</section><label className="report-picker"><span>OWASP ZAP JSON report <small>Choose a .json file exported from ZAP.</small></span><input type="file" accept=".json,application/json" required onChange={(event) => setAssessmentFile(event.target.files?.[0] ?? null)} />{assessmentFile && <small className="selected-file">{assessmentFile.name}</small>}</label></>}
        {notice && <div className="formerror" role="alert">{formMode === "assessment" && noticeError && aiError ? "The AI is unavailable. The report can still be imported and findings reviewed." : notice}</div>}
        <div className="modalactions"><button type="button" className="secondary" disabled={busy} onClick={() => { setShowForm(false); if (setupImportOpen) setSetupImportOpen(false); }}>Cancel</button><button className="primary" disabled={busy || !target.authorized || (formMode === "assessment" && !assessmentFile)}>{busy ? formMode === "assessment" ? "Saving & importing…" : DEMO_MODE ? "Saving…" : "Checking…" : formMode === "assessment" ? selectedAssessmentTarget ? "Import report" : "Save & import" : DEMO_MODE ? "Save preview target" : "Save website"}</button></div>
      </form>
    </div>}

    {findingActionDialog && <div className="modal-backdrop finding-action-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setFindingActionDialog(null); }}><form className="modal finding-action-dialog" role="dialog" aria-modal="true" aria-labelledby="finding-action-title" onSubmit={(event) => { event.preventDefault(); void submitFindingActionDialog(); }}><div className="modalhead"><div><div className="eyebrow">FINDING ACTION</div><h2 id="finding-action-title">{findingActionDialog.action}</h2></div><button type="button" className="close" aria-label="Close" onClick={() => setFindingActionDialog(null)}><IconX /></button></div><p className="formintro">{findingActionDialog.action === "Mark as solved" ? "Confirm that a person implemented the fix. The finding will still need a retest." : findingActionDialog.action === "Retest" ? "Record a human retest result. This does not run a scan." : findingActionDialog.action === "Add task" ? "This task is saved in this browser for your signed-in account." : findingActionDialog.action === "Snooze" ? "Hide the reminder temporarily on this browser." : "Change the assessor severity only; the original ZAP rating remains saved."}</p>{findingActionDialog.action === "Add task" && <label>Task<textarea autoFocus rows={3} value={findingActionDialog.value} onChange={(event) => setFindingActionDialog({ ...findingActionDialog, value: event.target.value })} placeholder="What needs to be done?" /></label>}{findingActionDialog.action === "Snooze" && <label>Snooze for<select value={findingActionDialog.value} onChange={(event) => setFindingActionDialog({ ...findingActionDialog, value: event.target.value })}><option value="1">1 day</option><option value="7">7 days</option><option value="30">30 days</option></select></label>}{findingActionDialog.action === "Adjust severity" && <label>Assessor severity<select value={findingActionDialog.value} onChange={(event) => setFindingActionDialog({ ...findingActionDialog, value: event.target.value })}>{["Critical", "High", "Medium", "Low", "Informational"].map((risk) => <option key={risk}>{risk}</option>)}</select></label>}{findingActionDialog.action === "Mark as solved" && <label className="finding-action-attest"><input type="checkbox" checked={findingActionDialog.value === "confirmed"} onChange={(event) => setFindingActionDialog({ ...findingActionDialog, value: event.target.checked ? "confirmed" : "" })} /> I verified that the fix has been implemented.</label>}{findingActionDialog.action === "Retest" && <><label>Retest result<select value={findingActionDialog.value} onChange={(event) => setFindingActionDialog({ ...findingActionDialog, value: event.target.value })}><option value="passed">Passed</option><option value="failed">Failed</option></select></label><label>Notes (optional)<textarea rows={2} value={findingActionDialog.notes} onChange={(event) => setFindingActionDialog({ ...findingActionDialog, notes: event.target.value })} placeholder="What did you verify?" /></label></>}<div className="modalactions"><button type="button" className="secondary" onClick={() => setFindingActionDialog(null)}>Cancel</button><button type="submit" className="primary" disabled={findingActionDialog.action === "Mark as solved" && findingActionDialog.value !== "confirmed"}>{findingActionDialog.action === "Add task" && !findingActionDialog.value.trim() ? "Save task" : findingActionDialog.action === "Snooze" ? "Snooze finding" : findingActionDialog.action === "Retest" ? "Save retest" : findingActionDialog.action === "Mark as solved" ? "Confirm fix implemented" : findingActionDialog.action === "Adjust severity" ? "Save severity" : "Save"}</button></div></form></div>}

    {repositoryEvidenceFinding && <div className="modal-backdrop repository-evidence-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setRepositoryEvidenceModalId(""); }}>
      <section className="modal repository-evidence-dialog" role="dialog" aria-modal="true" aria-labelledby="repository-evidence-title">
        <header className="repository-evidence-modal-head"><div><div className="eyebrow">REPOSITORY CODE EVIDENCE</div><h2 id="repository-evidence-title">{repositoryEvidenceFinding.title}</h2><p><b>{repositoryEvidenceFinding.repository_context?.repository_identity || repositoryEvidenceFinding.repository_identity || githubConnection.repository_identity || "earljonas/contnental-gym"}</b>{(repositoryEvidenceFinding.repository_context?.branch || repositoryEvidenceFinding.repository_branch || githubConnection.branch) && <> · {repositoryEvidenceFinding.repository_context?.branch || repositoryEvidenceFinding.repository_branch || githubConnection.branch}</>}{(repositoryEvidenceFinding.repository_context?.commit_sha || repositoryEvidenceFinding.repository_commit || githubConnection.commit_sha) && <> · <code>{repositoryEvidenceFinding.repository_context?.commit_sha || repositoryEvidenceFinding.repository_commit || githubConnection.commit_sha}</code></>}</p><span className={`repository-match-status ${["matched", "partial", "verified"].includes((repositoryEvidenceFinding.repository_context?.repository_status || repositoryEvidenceFinding.repository_status || "").toLowerCase()) ? "matched" : "unverified"}`}>{repositoryEvidenceFinding.repository_context?.repository_status || repositoryEvidenceFinding.repository_status || "UNVERIFIED repository"}</span></div><button type="button" className="close" aria-label="Close code evidence" onClick={() => setRepositoryEvidenceModalId("")}><IconX /></button></header>
        <div className="repository-evidence-modal-content">
          {repositoryEvidenceFinding.repository_context?.files?.length ? <><p className="repository-modal-note">These files came from the pinned GitHub commit and were included in Groq’s review. Groq’s finding-specific explanation appears on the detail page; open a file below only when you want to inspect the raw excerpt.</p><ol className="repository-numbered-evidence">{repositoryEvidenceFinding.repository_context.files.map((file) => <li key={file.path}><details><summary>{file.path}:{file.line_range || `${file.start_line ?? 1}-${file.end_line ?? "?"}`}</summary><pre>{file.snippet || file.lines.join("\n")}</pre></details></li>)}</ol></> : repositoryEvidenceLoadingIds.includes(repositoryEvidenceFinding.id) ? <p className="repository-evidence-loading" role="status">Loading bounded repository context and numbered source excerpts…</p> : <><p className="repository-evidence-error">{repositoryEvidenceErrors[repositoryEvidenceFinding.id] || repositoryEvidenceFinding.repository_context?.error || "No numbered source excerpts are available for this finding yet."}</p>{githubConnection.status === "connected" && <button type="button" className="secondary" onClick={() => void loadRepositoryEvidence(repositoryEvidenceFinding)}>Retry loading code evidence</button>}</>}
        </div>
        <footer className="repository-evidence-modal-footer"><span>{repositoryEvidenceFinding.repository_context?.files?.length ? "Review this code context with Groq using Ask Groq to review." : "Source context is not sent to Groq until it is loaded."}</span><button type="button" className="secondary" onClick={() => setRepositoryEvidenceModalId("")}>Close</button></footer>
      </section>
    </div>}

    {autoFixFinding && <div className="modal-backdrop autofix-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setAutoFixFindingId(""); }}>
      {(() => {
        const analysis = autoFixFinding.ai_analysis?.result;
        const context = autoFixFinding.repository_context;
        const severity = analysis?.suggested_severity || autoFixFinding.scanner_severity;
        const findingScan = scans.find((candidate) => candidate.id === autoFixFinding.scan_id);
        const findingTarget = findingScan ? targetFor(findingScan) : null;
        let findingHost = "";
        let findingPath = "";
        try { const parsedUrl = new URL(autoFixFinding.url); findingHost = parsedUrl.hostname.toLowerCase().replace(/\.$/, ""); findingPath = parsedUrl.pathname.toLowerCase(); } catch { /* Keep old malformed report URLs readable. */ }
        const isStaticAsset = Boolean(context?.static_artifact) || /\.(?:woff2?|ttf|otf|eot|js|mjs|css|png|svg|ico|map)$/i.test(findingPath) || findingPath.includes("/_next/static/");
        const targetHosts = [findingTarget?.url, ...(findingTarget?.approved_domains ?? [])].flatMap((value) => {
          if (!value) return [];
          try { return [new URL(value.includes("://") ? value : `https://${value}`).hostname.toLowerCase().replace(/\.$/, "")]; } catch { return []; }
        });
        const approvedStaticAsset = isStaticAsset && (["production", "preview"].includes(context?.deployment_environment || "") || Boolean(findingHost && targetHosts.includes(findingHost)));
        const repositoryStatus = approvedStaticAsset ? "Approved static asset" : context?.repository_status || context?.status || autoFixFinding.repository_status || "UNVERIFIED repository";
        const repositoryIsMatched = approvedStaticAsset || ["matched", "partial", "verified"].includes(repositoryStatus.toLowerCase());
        const fixIsReviewable = analysis?.fix_status === "NOT_VERIFIED";
        const diff = fixIsReviewable ? analysis?.proposed_diff?.trim() || "" : "";
        const additions = diff.split("\n").filter((line) => line.startsWith("+") && !line.startsWith("+++")).length;
        const deletions = diff.split("\n").filter((line) => line.startsWith("-") && !line.startsWith("---")).length;
        const filePath = analysis?.exact_file_path || analysis?.primary_recommendation?.file_path || "File not verified";
        const copyCode = fixIsReviewable ? analysis?.copy_paste_code || analysis?.primary_recommendation?.code || "" : "";
        return <section className="modal autofix-dialog" role="dialog" aria-modal="true" aria-labelledby="autofix-title">
          <header className="autofix-header"><div><div className="eyebrow">{autoFixView === "analysis" ? "ATTACK ANALYSIS" : "HUMAN REVIEW · FIX SUGGESTION"}</div><h2 id="autofix-title">{autoFixFinding.title}</h2><div className="autofix-meta"><span className={severityChipClass(severity)}>{displaySeverityLabel(severity)}</span><span>{analysis?.evidence_assessment ? `Evidence: ${analysis.evidence_assessment.replaceAll("_", " ")}` : "Evidence not assessed"}</span><span className={`repository-match-status ${repositoryIsMatched ? "matched" : "unverified"}`}>{repositoryStatus}</span></div></div><button type="button" className="close" aria-label="Close" onClick={() => setAutoFixFindingId("")}><IconX /></button></header>
          <nav className="autofix-tabs" aria-label="Finding analysis views"><button type="button" className={autoFixView === "analysis" ? "selected" : ""} onClick={() => setAutoFixView("analysis")}>Attack analysis</button><button type="button" className={autoFixView === "autofix" ? "selected" : ""} onClick={() => setAutoFixView("autofix")}>Fix preview &amp; human review</button></nav>
          <div className="autofix-content">
            {autoFixView === "analysis" ? <>
              <section className="autofix-section"><h3>Summary</h3><p>{plainText(analysis?.explanation || "") || "No AI summary is available."}</p></section>
              <section className="autofix-section"><h3>Code assessment</h3>{analysis?.exact_file_path && <p><b>Relevant location:</b> <code>{analysis.exact_file_path}</code></p>}<p>{plainText(analysis?.reasoning || analysis?.root_cause?.summary || analysis?.evidence_reasoning || "") || "Groq has not returned a code-grounded assessment. Run its review to see what the supplied source does or does not establish."}</p></section>
              <section className="autofix-section"><h3>Risk / attack path</h3><p>{plainText(analysis?.attack_path || "") || "The supplied evidence does not establish an attack path."}</p><p className="muted">{plainText(analysis?.possible_impact || "") || "Potential impact was not established from the available evidence."}</p></section>
              <section className="autofix-section"><h3>Evidence</h3>
                <article className="autofix-evidence"><b>1 · ZAP report · {autoFixFinding.url}</b><p>{plainText(autoFixFinding.evidence || "") || "The uploaded report contains no additional evidence for this finding."}</p><small>{autoFixFinding.category} · {autoFixFinding.scanner_severity} · {analysis?.evidence_assessment || "Not assessed"}</small></article>
                {(context?.files || []).map((file, index) => <article className="autofix-evidence" key={file.path}><b>{index + 2} · {file.path}:{file.line_range || `${file.start_line ?? 1}-${file.end_line ?? "?"}`}</b><pre>{file.snippet || file.lines.join("\n")}</pre></article>)}
                {!context?.files?.length && <p className="muted">No numbered repository excerpts are loaded. Use “Load code evidence” on the finding to fetch them.</p>}
                {context?.commit_sha && <small className="muted">{context.repository_identity} · {context.branch} · {context.commit_sha}</small>}
              </section>
              <section className="autofix-section"><h3>Remediation</h3><p>{plainText(analysis?.primary_recommendation?.summary || analysis?.remediation || autoFixFinding.remediation || "") || "No grounded remediation is available."}</p>{analysis?.alternatives?.map((option, index) => <details key={index}><summary>{option.option}</summary><p>{plainText(option.trade_offs)}</p></details>)}</section>
              <section className="autofix-section"><h3>AI verification suggestion</h3>{analysis?.verification_steps?.length ? analysis.verification_steps.map((step, index) => <article className="human-verification-step" key={`${step.tool}-${index}`}><b>{step.tool}{step.where ? ` · ${step.where}` : ""}</b><ol>{step.steps.map((line, lineIndex) => <li key={lineIndex}>{plainText(line)}</li>)}</ol>{step.expected_result && <p><b>Expected result:</b> {plainText(step.expected_result)}</p>}</article>) : <p>{plainText(analysis?.verification_step || "Groq did not return a verification procedure. Do not treat this fix as verified.")}</p>}{analysis?.fix_status && <span className="fix-status-note not-verified">AI suggestion · {analysis.fix_status === "NOT_VERIFIED" ? "NOT VERIFIED" : analysis.fix_status}</span>}</section>
            </> : <>
              <section className="human-review-guide"><div><div className="eyebrow">HUMAN REVIEW REQUIRED</div><h3>Check the proposal before changing anything</h3><p>Groq creates a review proposal only. It does not edit GitHub, create a pull request, or deploy to Vercel or Render.</p></div><ol><li>Confirm the repository, branch, commit, and file path match the target you intend to change.</li><li>Compare the proposed change with Groq’s cited code and the original ZAP evidence. Stop if the connection is unclear.</li><li>Ask a reviewer to approve it, then apply it on a separate branch.</li><li>Run the project checks and verify the behavior in staging or another authorized test environment.</li><li>Use the normal release process, then retest the finding and record the result.</li></ol></section>
              <div className="autofix-patch-summary"><span className={`repository-match-status ${analysis && repositoryIsMatched ? "matched" : "unverified"}`}>{analysis ? `AI suggestion · ${analysis.fix_status || "NOT VERIFIED"}` : "UNVERIFIED · no AI review"}</span><p>{plainText(analysis?.primary_recommendation?.summary || analysis?.explanation || "") || "Groq has not produced a fix proposal. Run its review before assessing a suggested change."}</p><b>{filePath}</b></div>
              {analysis?.fix_status === "NOT_VERIFIED" && Boolean(analysis.fix_steps?.length) && <section className="autofix-section"><h3>Where Groq recommends making the change</h3>{analysis.fix_steps?.map((step, index) => <article className="human-verification-step" key={`${step.where}-${index}`}><b>{plainText(step.fix_area?.replaceAll("_", " ") || step.tool)} · {step.where}</b><ol>{step.steps.map((line, lineIndex) => <li key={lineIndex}>{plainText(line)}</li>)}</ol>{step.expected_result && <p><b>Expected result:</b> {plainText(step.expected_result)}</p>}</article>)}</section>}
              {diff ? <div className="autofix-diff"><div className="autofix-diff-head"><span>{filePath}</span><span className="diff-count"><i>+{additions}</i> <em>-{deletions}</em></span></div><UnifiedDiff text={diff} /></div> : <div className="autofix-no-diff"><b>{analysis?.fix_status === "UNVERIFIED" ? "UNVERIFIED · proposal withheld" : analysis?.fix_status === "NO_FIX" ? "NO_FIX · no change recommended" : analysis ? "No code patch returned" : "UNVERIFIED · AI review has not run"}</b><p>{analysis?.fix_status === "UNVERIFIED" ? plainText(analysis.remediation || "Groq could not ground a safe code change in the supplied evidence. Review its explanation and verification steps before proceeding.") : analysis?.fix_status === "NO_FIX" ? "Groq did not recommend a change for this finding." : analysis ? "Groq did not provide a source-grounded patch for this finding." : "Generate a Groq review to request a finding-specific assessment."}</p>{copyCode && <pre>{copyCode}</pre>}{!analysis && <button type="button" className="primary" disabled={aiRunningIds.includes(autoFixFinding.id)} onClick={() => void analyzeFinding(autoFixFinding)}>{aiRunningIds.includes(autoFixFinding.id) ? "Generating…" : "Generate AI fix"}</button>}</div>}
              {copyCode && <button type="button" className="secondary" title="Copies the suggestion only; it does not edit or deploy the repository." onClick={() => void navigator.clipboard?.writeText(copyCode)}>Copy suggestion for review</button>}
              <section className="autofix-section"><h3>AI-generated verification steps</h3>{analysis?.verification_steps?.length ? analysis.verification_steps.map((step, index) => <article className="human-verification-step" key={`${step.tool}-${index}`}><b>{step.tool}{step.where ? ` · ${step.where}` : ""}</b><ol>{step.steps.map((line, lineIndex) => <li key={lineIndex}>{plainText(line)}</li>)}</ol>{step.expected_result && <p><b>Expected result:</b> {plainText(step.expected_result)}</p>}</article>) : <p>{plainText(analysis?.verification_step || "No AI-generated verification steps are available. Do not mark the fix solved until it has been checked by a person.")}</p>}</section>
            </>}
          </div>
          <footer className="autofix-footer"><span>Human decision required · no PR is created and no code is applied.</span><button type="button" className="secondary" onClick={() => setAutoFixFindingId("")}>Close</button></footer>
        </section>;
      })()}
    </div>}

    {deleteAuditTarget && <div className="modal-backdrop" role="presentation">
      <section className="modal" role="alertdialog" aria-modal="true" aria-labelledby="clear-audit-title">
        <div className="modalhead"><div><div className="eyebrow">DELETE UPLOADED REPORT</div><h2 id="clear-audit-title">Delete this report and its findings?</h2></div><button type="button" className="close" aria-label="Close" onClick={() => { setDeleteAuditTarget(null); setClearAuditConfirmText(""); }}><IconX /></button></div>
        <p className="formintro">This permanently deletes the uploaded report and its <b>{deleteAuditTarget.findings_count} findings</b> from {targetFor(deleteAuditTarget)?.name ?? "the selected website"}, including AI explanations and review decisions. Uploaded by <b>{uploaderName(deleteAuditTarget)}</b>{deleteAuditTarget.uploaded_by_email ? ` (${deleteAuditTarget.uploaded_by_email})` : "; uploader email not recorded"}. It does not remove the target or other audits.</p>
        <label className="clear-confirm-label">Type the website name <strong>{deleteConfirmationName}</strong> to confirm<input autoComplete="off" spellCheck={false} value={clearAuditConfirmText} onChange={(event) => setClearAuditConfirmText(event.target.value)} /></label>
        {noticeError && notice && <div className="formerror" role="alert">{notice}</div>}
        <div className="modalactions"><button type="button" className="secondary" disabled={busy} onClick={() => { setDeleteAuditTarget(null); setClearAuditConfirmText(""); }}>Cancel</button><button type="button" className="clear-audit" disabled={busy || !canClearAudit} onClick={() => void clearAudit(deleteAuditTarget)}>{busy ? "Deleting…" : "Delete report and findings"}</button></div>
      </section>
    </div>}

    {aiSettingsReady && !groqSetupComplete && !setupImportOpen && <div className="groq-onboarding-backdrop">
      <section className="groq-onboarding-dialog" role="dialog" aria-modal="true" aria-labelledby="groq-setup-title" aria-describedby="groq-setup-description">
        <div className="eyebrow">FIRST-TIME SETUP · STEP {setupStep} OF 3</div>
        <h2 id="groq-setup-title">{setupStep === 1 ? "Connect to Groq" : setupStep === 2 ? "Prepare your ZAP report" : "Import your report"}</h2>
        <p id="groq-setup-description">Complete each step in order. Your progress is saved for this browser session.</p>
        <div className="setup-progress" aria-label={`Step ${setupStep} of 3`}><span className={setupStep === 1 ? "current" : setupStep > 1 ? "done" : ""}>{setupStep > 1 ? "✓" : "1."} Groq service</span><span className={setupStep === 2 ? "current" : setupStep > 2 ? "done" : ""}>{setupStep > 2 ? "✓" : "2."} ZAP JSON</span><span className={setupStep === 3 ? "current" : ""}>3. Upload</span></div>
        {setupStep === 1 && <div className="groq-setup-steps single-step">
          <article><b>1. Connect to Groq</b><p>The project maintainer configures GROQ_API_KEY on the backend. The key is not entered into this page or sent to your browser.</p><div className="service"><div><b>Server connection</b><small>{health?.services?.ai?.detail ?? "Checking connection…"}</small></div><span className="status">{health?.services?.ai?.status ?? "starting"}</span></div><button type="button" className="secondary" disabled={groqTestBusy} onClick={() => void testGroqConnection()}>{groqTestBusy ? "Checking…" : "Check Groq connection"}</button></article>
        </div>}
        {setupStep === 2 && <div className="groq-setup-steps single-step"><article><b>2. Install ZAP and export your own JSON</b><p><a href="https://www.zaproxy.org/download/" target="_blank" rel="noreferrer">Download OWASP ZAP Desktop ↗</a>. In ZAP choose <b>Quick Start → Automated Scan</b>, enter only a website you own or have explicit written permission to test, click <b>Attack</b>, and wait for the scan.</p><p>Then choose <b>Report → Generate Report… → Traditional JSON Report</b>, select the site, choose a save location, and generate the report. <a href="https://www.zaproxy.org/docs/desktop/addons/report-generation/" target="_blank" rel="noreferrer">Open the ZAP report guide ↗</a></p><label className="setup-check"><input type="checkbox" checked={setupZapInstalled} onChange={(event) => { setSetupZapInstalled(event.target.checked); window.sessionStorage.setItem("web-assessment-zap-installed", String(event.target.checked)); }} /> I installed or already have OWASP ZAP.</label><label className="setup-check"><input type="checkbox" checked={setupAuthorized} onChange={(event) => { setSetupAuthorized(event.target.checked); window.sessionStorage.setItem("web-assessment-test-authorized", String(event.target.checked)); }} /> I have permission to test the website I will report.</label><label className="setup-check"><input type="checkbox" checked={setupJsonReady} onChange={(event) => { setSetupJsonReady(event.target.checked); window.sessionStorage.setItem("web-assessment-zap-json-ready", String(event.target.checked)); }} /> I exported my own ZAP JSON report.</label></article></div>}
        {setupStep === 3 && <div className="groq-setup-steps single-step"><article><b>3. Upload and confirm</b><p>Your own report will be recorded under your school email surname (<b>{userSurname || "your surname"}</b>). After import, use <b>Pentest activity</b> in the sidebar to track your upload, vulnerability categories, review progress, and completion.</p><p>The workspace is shared: other signed-in testers can see uploaded reports and activity. Do not upload private or unauthorized data.</p><div className="setup-confirmation"><IconCircleCheck size={18} /> Groq service checked · ZAP report checklist completed</div></article></div>}
        {groqTestError && <p className="groq-onboarding-error" role="alert">{groqTestError}</p>}
        {setupStep === 1 ? <button type="button" className="primary groq-onboarding-continue" disabled={groqTestBusy || health?.services?.ai?.status !== "configured"} onClick={() => void finishGroqSetup()}>{groqTestBusy ? "Checking your key…" : "Test service and continue"}</button> : setupStep === 2 ? <button type="button" className="primary groq-onboarding-continue" disabled={!setupZapInstalled || !setupAuthorized || !setupJsonReady} onClick={() => { setSetupStep(3); window.sessionStorage.setItem(SETUP_STEP_SESSION_KEY, "3"); }}>Continue to upload</button> : <button type="button" className="primary groq-onboarding-continue" onClick={openSetupImport}>Choose my ZAP JSON report</button>}
        {setupStep > 1 && <button type="button" className="secondary setup-back" onClick={() => { const previous = setupStep - 1; setSetupStep(previous); window.sessionStorage.setItem(SETUP_STEP_SESSION_KEY, String(previous)); }}>Back</button>}
        <p className="groq-onboarding-privacy">The Groq API key stays in the backend environment. This browser never receives or stores it.</p>
      </section>
    </div>}
  </div>;
}
