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
  X as IconX,
} from "lucide-react";
import { IconBrandGithub } from "@tabler/icons-react";

const API = "/backend";
const DEMO_MODE = process.env.NEXT_PUBLIC_DEMO_MODE === "true";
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
const GROQ_KEY_SESSION_KEY = "web-assessment-groq-key-v1";
const SETUP_DONE_SESSION_KEY = "web-assessment-first-run-complete-v1";
const SETUP_STEP_SESSION_KEY = "web-assessment-first-run-step-v1";
type ThemePreference = "light" | "dark" | "system";

async function apiFetch(input: RequestInfo | URL, init: RequestInit = {}) {
  const response = await fetch(input, { ...init, credentials: "same-origin" });
  if (response.status === 401 && typeof window !== "undefined") window.dispatchEvent(new Event("assessment-session-expired"));
  return response;
}

function aiAnalysisRequestOptions(): RequestInit {
  const apiKey = window.sessionStorage.getItem(GROQ_KEY_SESSION_KEY)?.trim();
  if (!apiKey) throw new Error("Enter your Groq API key in Settings and save it before requesting a review.");
  return { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ api_key: apiKey }) };
}

const nav = [
  { label: "Dashboard", name: "Overview", icon: IconLayoutDashboard },
  { label: "Assessments", name: "Reports", icon: IconListDetails },
  { label: "Vulnerability Findings", name: "Issues", icon: IconAlertTriangle },
  { label: "Pentest activity", name: "Pentest activity", icon: IconClipboardList },
  { label: "Reports", name: "PDF reports", icon: IconFileText },
  { label: "Settings", name: "Settings", icon: IconSettings },
];

type Service = { status: string; detail: string };
type Health = { services: Record<string, Service> };
type RegisteredTarget = {
  id: string;
  name: string;
  url: string;
  application_description: string;
  owner_contact: string;
  in_scope: string[];
  out_of_scope: string[];
};
type Finding = {
  id: string;
  scan_id: string;
  title: string;
  url: string;
  category: string;
  scanner_severity: string;
  description: string;
  remediation: string;
  evidence: string;
  classification: Record<string, unknown>;
  verification: string;
  assessor_severity: string | null;
  assessor_comment: string;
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
      affected_parameters?: string[];
      investigation_steps?: AiActionStep[];
      fix_steps?: AiActionStep[];
      verification_steps?: AiActionStep[];
      requires_active_test?: boolean;
      active_test_note?: string;
    };
    notice: string;
  } | null;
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
type WorkspaceMember = { email: string; surname: string };
type PracticeAssignment = {
  id: string; scan_id: string; vulnerability_type: string; presenter_email: string; presenter_surname: string;
  assigned_by_email: string; assigned_by_surname: string; scheduled_for: string | null; conducted_at: string | null;
  conducted_by_email: string | null; conducted_by_surname: string | null; final_candidate: boolean; created_at: string | null;
};
type PracticeDraft = { presenter_email: string; scheduled_for: string; final_candidate: boolean };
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
  const [workspaceMembers, setWorkspaceMembers] = useState<WorkspaceMember[]>([]);
  const [practiceAssignments, setPracticeAssignments] = useState<PracticeAssignment[]>([]);
  const [practiceDrafts, setPracticeDrafts] = useState<Record<string, PracticeDraft>>({});
  const [userSurname, setUserSurname] = useState("");
  const [findingPathFilter, setFindingPathFilter] = useState("");
  const [findingScanFilter, setFindingScanFilter] = useState("");
  const [findingSearch, setFindingSearch] = useState("");
  const [findingSeverityFilter, setFindingSeverityFilter] = useState("Any risk level");
  const [findingReviewFilter, setFindingReviewFilter] = useState("Any status");
  const [findingPage, setFindingPage] = useState(1);
  const [findingsPageSize, setFindingsPageSize] = useState(10);
  const [assessmentSearch, setAssessmentSearch] = useState("");
  const [reportSearch, setReportSearch] = useState("");
  const [shortcutModifier, setShortcutModifier] = useState("Ctrl");
  const [assessmentFilter, setAssessmentFilter] = useState("All");
  const assessmentSearchRef = useRef<HTMLInputElement>(null);
  const reportSearchRef = useRef<HTMLInputElement>(null);
  const findingSearchRef = useRef<HTMLInputElement>(null);
  const visitLoggedRef = useRef(false);
  const [settingsView, setSettingsView] = useState("Target & scope");
  const [themePreference, setThemePreference] = useState<ThemePreference>("dark");
  const [groqApiKey, setGroqApiKey] = useState("");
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
  const [deleteAuditTarget, setDeleteAuditTarget] = useState<Scan | null>(null);
  const [clearAuditConfirmText, setClearAuditConfirmText] = useState("");
  const [aiRunningIds, setAiRunningIds] = useState<string[]>([]);
  const [aiError, setAiError] = useState("");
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
    try {
      const savedKey = window.sessionStorage.getItem(GROQ_KEY_SESSION_KEY) ?? "";
      setGroqApiKey(savedKey);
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
    const googleErrors: Record<string, string> = {
      not_configured: "Google sign-in has not been set up for this website yet.",
      state: "The sign-in request expired or could not be verified. Please try again.",
      cancelled: "Google sign-in was cancelled.",
      exchange: "Google could not complete sign-in. Please try again.",
      not_allowed: "This Google account has not been given access to the workspace.",
      verify: "Google could not verify this account. Please try again.",
      network: "Could not reach the sign-in service. Please try again.",
    };
    const errorCode = new URLSearchParams(window.location.search).get("google_error");
    if (errorCode) {
      setLoginError(googleErrors[errorCode] ?? "Google sign-in could not be completed.");
      window.history.replaceState(null, "", window.location.pathname);
    }
    void Promise.all([
      fetch(`${API}/auth/session`, { credentials: "same-origin", cache: "no-store" }).then((response) => response.json()),
      fetch("/api/auth/google/config", { cache: "no-store" }).then((response) => response.json()),
    ]).then(([session, google]) => {
      if (!active) return;
      setAuthConfigured(Boolean(session.configured && google.configured));
      setAuthenticated(Boolean(session.authenticated));
      setUserSurname(String(session.surname ?? ""));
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
      try { window.sessionStorage.removeItem(GROQ_KEY_SESSION_KEY); } catch { /* Continue clearing the signed-in workspace. */ }
      try { [SETUP_DONE_SESSION_KEY, SETUP_STEP_SESSION_KEY, "web-assessment-zap-installed", "web-assessment-test-authorized", "web-assessment-zap-json-ready"].forEach((key) => window.sessionStorage.removeItem(key)); } catch { /* The setup gate will reset on the next sign-in. */ }
      setGroqApiKey(""); setGroqSetupComplete(false);
      setSetupStep(1); setSetupZapInstalled(false); setSetupAuthorized(false); setSetupJsonReady(false); setSetupImportOpen(false); setActivities([]); setWorkspaceMembers([]); setPracticeAssignments([]); setPracticeDrafts({}); setUserSurname("");
      setTargets([]); setScans([]); setFindings([]); setRegistered(null); setHealth(null);
    };
    window.addEventListener("assessment-session-expired", expired);
    return () => { active = false; window.removeEventListener("assessment-session-expired", expired); };
  }, []);

  async function signOut() {
    try { await fetch(`${API}/auth/logout`, { method: "POST", credentials: "same-origin" }); } catch { /* Clear the local view even if the server is unavailable. */ }
    try { window.sessionStorage.removeItem(GROQ_KEY_SESSION_KEY); } catch { /* The key remains tab-scoped if browser storage is unavailable. */ }
    try { [SETUP_DONE_SESSION_KEY, SETUP_STEP_SESSION_KEY, "web-assessment-zap-installed", "web-assessment-test-authorized", "web-assessment-zap-json-ready"].forEach((key) => window.sessionStorage.removeItem(key)); } catch { /* Clear setup state on the next sign-in. */ }
    setGroqApiKey(""); setGroqSetupComplete(false);
    setSetupStep(1); setSetupZapInstalled(false); setSetupAuthorized(false); setSetupJsonReady(false); setSetupImportOpen(false); setActivities([]); setWorkspaceMembers([]); setPracticeAssignments([]); setPracticeDrafts({}); setUserSurname("");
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

  async function loadWorkspace() {
    if (DEMO_MODE) {
      const state = loadDemoState();
      setTargets(state.targets);
      setRegistered(state.targets[0] ?? null);
      setFindings(state.findings);
      setScans(state.scans);
      return;
    }
    const [targetResponse, scanResponse, findingResponse, activityResponse, practiceResponse] = await Promise.all([
      apiFetch(`${API}/targets`),
      apiFetch(`${API}/scans`),
      apiFetch(`${API}/findings`),
      apiFetch(`${API}/activity`).catch(() => null),
      apiFetch(`${API}/practice-workspace`).catch(() => null),
    ]);
    const [targetRows, scanRows, findingRows, activityRows, practiceData] = await Promise.all([
      targetResponse.ok ? readApiJson(targetResponse) : [],
      scanResponse.ok ? readApiJson(scanResponse) : [],
      findingResponse.ok ? readApiJson(findingResponse) : [],
      activityResponse?.ok ? readApiJson(activityResponse) : [],
      practiceResponse?.ok ? readApiJson(practiceResponse) : { members: [], assignments: [] },
    ]);
    setTargets(targetRows as RegisteredTarget[]);
    setRegistered((current) =>
      current ? (targetRows as RegisteredTarget[]).find((row) => row.id === current.id) ?? current : (targetRows as RegisteredTarget[])[0] ?? null,
    );
    setScans(scanRows as Scan[]);
    setFindings(findingRows as Finding[]);
    setActivities(activityRows as ActivityEvent[]);
    setWorkspaceMembers((practiceData.members ?? []) as WorkspaceMember[]);
    setPracticeAssignments((practiceData.assignments ?? []) as PracticeAssignment[]);
  }

  async function refreshActivity() {
    if (DEMO_MODE) return;
    try {
      const response = await apiFetch(`${API}/activity`);
      if (response.ok) setActivities((await readApiJson(response)) as ActivityEvent[]);
    } catch { /* Activity history can refresh on the next workspace load. */ }
  }

  async function refreshPracticeWorkspace() {
    if (DEMO_MODE) return;
    try {
      const response = await apiFetch(`${API}/practice-workspace`);
      if (!response.ok) return;
      const data = await readApiJson(response);
      setWorkspaceMembers((data.members ?? []) as WorkspaceMember[]);
      setPracticeAssignments((data.assignments ?? []) as PracticeAssignment[]);
    } catch { /* Practice assignments reload with the workspace on the next visit. */ }
  }

  function localDateTimeValue(value: string | null | undefined) {
    if (!value) return "";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "" : new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  }

  async function savePracticeAssignment(scanId: string, vulnerabilityType: string) {
    const key = `${scanId}:${vulnerabilityType}`;
    const existing = practiceAssignments.find((item) => item.scan_id === scanId && item.vulnerability_type === vulnerabilityType);
    const draft = practiceDrafts[key] ?? { presenter_email: existing?.presenter_email ?? "", scheduled_for: localDateTimeValue(existing?.scheduled_for), final_candidate: existing?.final_candidate ?? false };
    if (!draft.presenter_email) { setNoticeError(true); setNotice("Choose a classmate to present this vulnerability first."); return; }
    try {
      const response = await apiFetch(`${API}/scans/${scanId}/practice-assignment`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ vulnerability_type: vulnerabilityType, presenter_email: draft.presenter_email, scheduled_for: draft.scheduled_for ? new Date(draft.scheduled_for).toISOString() : null, final_candidate: draft.final_candidate }) });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.detail || "Could not save this assignment.");
      setNoticeError(false); setNotice(`${vulnerabilityType} assigned for practice.`);
      await Promise.all([refreshPracticeWorkspace(), refreshActivity()]);
    } catch (error) { setNoticeError(true); setNotice(error instanceof Error ? error.message : "Could not save this assignment."); }
  }

  async function markPracticeConducted(assignment: PracticeAssignment) {
    try {
      const response = await apiFetch(`${API}/practice-assignments/${assignment.id}/conducted`, { method: "POST" });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.detail || "Could not record the practice.");
      setNoticeError(false); setNotice(`Practice recorded at ${new Date(data.conducted_at).toLocaleString()}.`);
      await Promise.all([refreshPracticeWorkspace(), refreshActivity()]);
    } catch (error) { setNoticeError(true); setNotice(error instanceof Error ? error.message : "Could not record the practice."); }
  }

  async function toggleFinalCandidate(assignment: PracticeAssignment) {
    try {
      const response = await apiFetch(`${API}/practice-assignments/${assignment.id}/candidate`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ final_candidate: !assignment.final_candidate }) });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.detail || "Could not update the final pool.");
      await Promise.all([refreshPracticeWorkspace(), refreshActivity()]);
    } catch (error) { setNoticeError(true); setNotice(error instanceof Error ? error.message : "Could not update the final pool."); }
  }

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

  function saveAiProviderSettings(): boolean {
    const apiKey = groqApiKey.trim();
    if (!apiKey) {
      setNoticeError(true);
      setNotice("Enter your Groq API key before saving.");
      return false;
    }
    try {
      window.sessionStorage.setItem(GROQ_KEY_SESSION_KEY, apiKey);
      setAiError("");
      setNoticeError(false);
      setNotice("Groq is ready in this browser session. New AI reviews will use Groq.");
      return true;
    } catch {
      setNoticeError(true);
      setNotice("This browser could not save the Groq key for this session.");
      return false;
    }
  }

  async function testGroqConnection(): Promise<boolean> {
    const apiKey = groqApiKey.trim();
    if (!apiKey) {
      setGroqTestError("Enter your Groq API key above first.");
      setGroqTestResult("");
      return false;
    }
    setGroqTestBusy(true);
    setGroqTestError("");
    setGroqTestResult("");
    try {
      const response = await fetch("/api/groq-test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ api_key: apiKey }),
      });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(String(data.detail || "Groq connection test failed."));
      setGroqTestResult(`Groq replied using ${data.model}: ${data.reply}`);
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
      setNotice(`AI review failed: ${message}`);
      setNoticeError(true);
    } finally {
      setAiRunningIds((ids) => ids.filter((id) => id !== item.id));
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
        setNotice(`Audit cleared. Removed ${findings.length - nextFindings.length} findings and their review decisions.`);
        return;
      }
      const response = await apiFetch(`${API}/scans/${scan.id}`, { method: "DELETE" });
      const result = await readApiJson(response);
      if (!response.ok) throw new Error(result.detail || "Could not clear this audit");
      setScans((rows) => rows.filter((row) => row.id !== scan.id));
      setFindings((rows) => rows.filter((row) => row.scan_id !== scan.id));
      await refreshActivity();
      setDeleteAuditTarget(null);
      setNotice(`Audit cleared. Removed ${result.findings_deleted} findings and their review decisions.`);
    } catch (error) {
      setNoticeError(true);
      setNotice(error instanceof Error ? error.message : "Could not clear the selected audit");
    } finally {
      setBusy(false);
    }
  }

  const targetFor = (scan: Scan) => targets.find((item) => item.id === scan.target_id);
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
  const confirmedFindings = findings.filter((item) => item.verification === "confirmed").length;
  const practiceEntries = scans.flatMap((scan) => {
    const byTitle = new Map<string, Finding[]>();
    findingsFor(scan.id).forEach((finding) => byTitle.set(finding.title, [...(byTitle.get(finding.title) ?? []), finding]));
    return [...byTitle.entries()].map(([title, rows]) => ({ scan, title, rows, assignment: practiceAssignments.find((item) => item.scan_id === scan.id && item.vulnerability_type === title) }));
  });
  const finalPracticeCandidates = practiceEntries.filter((entry) => entry.assignment?.final_candidate);
  const filteredAssessments = scans.filter((scan) => {
    const stats = statsFor(scan);
    const query = assessmentSearch.trim().toLowerCase();
    const targetInfo = targetFor(scan);
    const searchable = `${targetInfo?.name ?? ""} ${targetInfo?.url ?? ""} ${scan.source}`.toLowerCase();
    return (assessmentFilter === "All" || stats.status === assessmentFilter) && (!query || searchable.includes(query));
  });
  const filteredReports = scans.filter((scan) => {
    const query = reportSearch.trim().toLowerCase();
    const info = targetFor(scan);
    return !query || `${info?.name ?? ""} ${info?.url ?? ""} ${scan.source}`.toLowerCase().includes(query);
  });

  const filteredFindings = findings.filter((item) => {
    const query = findingSearch.trim().toLowerCase();
    const searchable = `${item.title} ${item.category} ${item.url} ${item.description}`.toLowerCase();
    return (!findingPathFilter || endpointPath(item.url) === findingPathFilter)
      && (!findingScanFilter || item.scan_id === findingScanFilter)
      && (!query || searchable.includes(query))
      && (findingSeverityFilter === "Any risk level" || item.scanner_severity.toLowerCase() === findingSeverityFilter.toLowerCase())
      && (findingReviewFilter === "Any status" || item.verification === findingReviewFilter);
  });
  const findingsPageCount = Math.max(1, Math.ceil(filteredFindings.length / findingsPageSize));
  const currentFindingsPage = Math.min(findingPage, findingsPageCount);
  const paginatedFindings = filteredFindings.slice((currentFindingsPage - 1) * findingsPageSize, currentFindingsPage * findingsPageSize);
  const selectedFinding = findings.find((item) => item.id === selectedFindingId);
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
  const aiRiskOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, informational: 4, info: 4 };
  const aiHighlightFinding = [...aiReviewedReportFindings].sort((a, b) => (aiRiskOrder[a.ai_analysis?.result.suggested_severity.toLowerCase() ?? ""] ?? 5) - (aiRiskOrder[b.ai_analysis?.result.suggested_severity.toLowerCase() ?? ""] ?? 5))[0];
  const titles: Record<string, string> = {
    Dashboard: "Overview",
    "New Assessment": "New report",
    "Assessment Progress": "Preparing your review",
    Assessments: "Report history",
    "Vulnerability Findings": "Issues",
    "Pentest activity": "Pentest activity",
    Reports: "PDF reports",
    Settings: "Settings",
  };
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
          <h2>{scans.length ? "No assessments match these filters" : "No assessments yet"}</h2>
          <p>{scans.length ? "Clear the status filter or search another target." : "Upload an OWASP ZAP JSON report to create your first assessment record."}</p>
          {!scans.length && <button className="primary" onClick={startNewAssessment}><IconPlus size={16} /> New report</button>}
        </section>
      );
    }
    return (
      <div className="table-scroll">
        <table className={`data-table assessment-table${compact ? " compact" : ""}`}>
          <caption className="sr-only">Report history and review actions</caption>
          <thead><tr><th scope="col">Website</th><th scope="col">Date</th><th scope="col">Status</th><th scope="col">Issues</th>{!compact && <><th scope="col">High risk</th><th scope="col">AI</th><th scope="col">Review</th></>}<th scope="col">Actions</th></tr></thead>
          <tbody>{rows.map((scan) => {
            const info = targetFor(scan);
            const summary = statsFor(scan);
            return <tr key={scan.id}>
              <td><b>{info?.name ?? "Registered target"}</b><small>{info?.url ? new URL(info.url).hostname : scan.source}</small></td>
              <td>{new Date(scan.created_at).toLocaleDateString()}</td>
              <td><span className={`pill ${summary.status.toLowerCase().replaceAll(" ", "-")}`}><i />{summary.status}</span></td>
              <td>{scan.findings_count}</td>
              {!compact && <><td>{summary.criticalHigh}</td><td><span className={`ai-state ${summary.aiStatus === "Complete" ? "complete" : summary.aiStatus === "Unavailable" ? "unavailable" : ""}`}>{summary.aiStatus}</span></td><td>{summary.needsReview ? `${summary.needsReview} need review` : "Reviewed"}</td></>}
              <td><div className="row-actions"><button className="table-action" onClick={() => { setFindingPage(1); setFindingScanFilter(scan.id); setFindingPathFilter(""); setSection("Vulnerability Findings"); }}>Review</button><a className="table-action" href={`${API}/reports/${scan.id}/pdf`} target="_blank" rel="noreferrer">Report</a></div></td>
            </tr>;
          })}</tbody>
        </table>
      </div>
    );
  }

  function renderFindingCard(item: Finding) {
    const ai = item.ai_analysis?.result;
    const fixAreaLabels = { website_code: "Website code", hosting_settings: "Website hosting settings", backend: "Backend", database: "Database", server: "Server settings", scan_evidence: "Check the scan result", unknown: "Not identified from this report" };
    const actionSection = (title: string, steps?: AiActionStep[]) => steps?.length ? <section className="ai-action-section"><h3>{title}</h3><div className="ai-action-list">{steps.map((action, index) => {
      const cleanSteps = (action.steps ?? []).flatMap((step) => step.split(/\s+(?=\d+[.)]\s+)/).map((part) => part.replace(/^(?:\d+[.)]\s*)+/, "").trim()).filter(Boolean));
      const isFix = title === "Fix steps";
      return <article className="ai-action-card" key={`${title}-${index}`}><div className="ai-action-heading"><b>{isFix ? fixAreaLabels[action.fix_area ?? "unknown"] : action.tool || "Manual review"}</b>{!isFix && action.where && <span>{action.where}</span>}</div>{isFix && <div className="fix-location-guide"><p><b>Who can help:</b> {action.responsible_person || "Ask whoever manages or edits this website."}</p><p><b>Where to go:</b> {action.where ? `In the Contnental Gym website project, open ${action.where}.` : "The report does not identify the exact file or settings page. Ask the website maintainer before changing anything."}</p></div>}<ol>{cleanSteps.map((step, stepIndex) => <li key={stepIndex}>{step}</li>)}</ol>{action.expected_result && <p><b>What you should see:</b> {action.expected_result}</p>}{action.example && <div className="copyable-example"><pre>{action.example}</pre><button type="button" className="secondary copy-example" onClick={() => { void navigator.clipboard?.writeText(action.example ?? ""); }}>Copy</button></div>}</article>;
    })}</div></section> : null;
    const scannerLabel = item.scanner_severity.toLowerCase();
    const riskFallback = scannerLabel === "info" ? "Informational" : scannerLabel.charAt(0).toUpperCase() + scannerLabel.slice(1);
    const aiRiskLabel = ai?.suggested_severity && !["unknown", "unavailable"].includes(ai.suggested_severity.toLowerCase()) ? ai.suggested_severity : riskFallback;
    const selectedAiProvider = "Groq";
    return <article className="panel finding-card" key={item.id}>
      <div className="finding-head"><div><span className="eyebrow">ISSUE FROM REPORT · {item.category}</span><h2>{item.title}</h2></div><span className={`decision ${item.verification}`}>{item.verification === "needs_review" ? "To review" : item.verification === "rejected" ? "Not an issue" : "Confirmed"}</span></div>
      <p className="finding-url">{item.url}</p>
      {item.ai_analysis ? <section className="panel ai-analysis"><div className="ai-summary-head"><div className="eyebrow">AI EXPLANATION · {item.ai_analysis.provider}</div><div className="ai-summary-badges"><span className={severityChipClass(aiRiskLabel)}>{aiRiskLabel} risk</span><span className={`evidence-rating ${ai?.evidence_assessment ?? "insufficient"}`}>Evidence: {(ai?.evidence_assessment ?? "insufficient").replaceAll("_", " ")}</span></div></div><p className="ai-summary-copy">{ai?.explanation}</p><div className="ai-summary-impact"><b>Why this matters</b><p>{ai?.why_it_matters}</p></div><CompactDisclosure title="Check and fix steps" hint="Step-by-step instructions and how to confirm the fix"><div className="ai-detail-grid">{actionSection("How to check", ai?.investigation_steps)}{ai?.remediation && <section className="ai-action-section"><h3>Suggested fix</h3><p>{ai.remediation}</p></section>}{actionSection("Fix steps", ai?.fix_steps)}{actionSection("Check the fix", ai?.verification_steps)}</div>{ai?.requires_active_test && <div className="active-test-note"><b>A hands-on check may be needed:</b> {ai.active_test_note || "Only perform this check on the authorized website."}</div>}</CompactDisclosure><CompactDisclosure title="More about this result" hint="Evidence and original ZAP report text"><div className="technical-copy"><p><b>Possible harm:</b> {ai?.possible_impact}</p><p><b>Why this risk level:</b> {ai?.reasoning}</p><p><b>What ZAP reported:</b> {ai?.evidence_reasoning}</p>{Boolean(ai?.affected_parameters?.length) && <p><b>Affected details:</b> {ai?.affected_parameters?.join(", ")}</p>}<div className="evidence-section"><div className="eyebrow">ORIGINAL ZAP DESCRIPTION</div><p>{plainText(item.description) || "No description in the report."}</p><div className="eyebrow">ZAP'S SUGGESTED FIX</div><p>{plainText(item.remediation) || "No fix suggestion in the report."}</p><div className="eyebrow">EVIDENCE RECORDED</div><p>{item.evidence || "The report did not include extra evidence."}</p></div></div></CompactDisclosure><div className="ai-review-time">AI-assisted review · {new Date(item.ai_analysis.analyzed_at).toLocaleString()} <button className="textbutton" disabled={aiRunningIds.includes(item.id)} onClick={() => void analyzeFinding(item)}>{aiRunningIds.includes(item.id) ? "Reviewing…" : `Review again with ${selectedAiProvider}`}</button></div></section> : <section className="panel ai-analysis ai-missing"><div className="eyebrow">AI EXPLANATION</div><p>{aiRunningIds.includes(item.id) ? "AI is reviewing this issue…" : "No AI review yet. Choose when to spend a request."}</p>{!aiRunningIds.includes(item.id) && !DEMO_MODE && <button className="secondary" onClick={() => void analyzeFinding(item)}>Ask {selectedAiProvider} to review</button>}{Boolean(aiError) && <CompactDisclosure title="Why the AI could not answer"><p>{aiError}</p></CompactDisclosure>}</section>}
      <CompactDisclosure title="Your note" hint="Optional"><label className="comment-label"><span className="sr-only">Your note</span><textarea rows={2} value={item.assessor_comment} onChange={(event) => setFindings((rows) => rows.map((row) => row.id === item.id ? { ...row, assessor_comment: event.target.value } : row))} placeholder="What did you check? Is the suggested fix correct?" /></label></CompactDisclosure>
      <div className="decision-actions"><span className="ai-auto-status">{item.ai_analysis ? "Check the steps, then choose an answer." : aiRunningIds.includes(item.id) ? "AI is checking…" : "AI review not run"}</span><button className="secondary" onClick={() => void decideFinding(item, "needs_review")}>Decide later</button><button className="secondary" onClick={() => void decideFinding(item, "rejected")}>Not an issue</button><button className="primary" disabled={!item.ai_analysis} title={!item.ai_analysis ? "Review with AI before confirming" : "Confirm after checking that the issue is real and the fix works"} onClick={() => void decideFinding(item, "confirmed")}>Confirm</button></div>
    </article>;
  }

  if (authLoading) return <main className="signin-page"><div className="signin-main" aria-live="polite"><Logo className="signin-logo" title="Pentest Workbench" /><h1 className="signin-title">Signing you in</h1><div className="signin-loader" /></div></main>;

  if (!authenticated) return <main className="signin-page">
    <div className="signin-main">
      <Logo className="signin-logo" title="Pentest Workbench" />
      <h1 className="signin-title">Sign in</h1>
      {!authConfigured && <p className="signin-error" role="alert">Google sign-in is not configured yet.</p>}
      {loginError && <p className="signin-error" role="alert">{loginError}</p>}
      <button className="signin-btn" type="button" disabled={!authConfigured} onClick={() => window.location.assign("/api/auth/google/start")}>
        <svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5Z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.9c-.58 2.96-2.26 5.48-4.76 7.18l7.3 5.66c4.26-3.92 7.54-9.7 7.54-17.31Z"/><path fill="#FBBC05" d="M10.54 28.59a14.5 14.5 0 0 1 0-9.18l-7.98-6.19a24 24 0 0 0 0 21.56l7.98-6.19Z"/><path fill="#34A853" d="M24 48c6.48 0 11.92-2.13 15.89-5.81l-7.3-5.66c-2.02 1.35-4.6 2.15-8.59 2.15-6.26 0-11.57-4.22-13.46-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48Z"/></svg>
        Continue with Google
      </button>
      <p className="signin-note">Only Google Workspace accounts from <strong>umindanao.edu.ph</strong> can sign in.</p>
    </div>
  </main>;

  return <div className="shell">
    {mobileNav && <button className="nav-backdrop" aria-label="Close navigation" onClick={() => setMobileNav(false)} />}
    <aside className={`sidebar ${mobileNav ? "mobile-open" : ""}`}>
      <div className="brand"><Logo className="brandmark" title="Pentest Workbench" /><div><b>PENTEST WORKBENCH</b><small>WEB SECURITY ASSESSMENT</small></div><button className="mobileclose" aria-label="Close navigation" onClick={() => setMobileNav(false)}><IconX size={18} /></button></div>
      <div className="workspace-label">WORKSPACE</div>
      <nav aria-label="Workspace navigation">{nav.map((item) => <button key={item.label} aria-label={item.name ?? item.label} title={item.name ?? item.label} onClick={() => { setSection(item.label); setMobileNav(false); }} className={section === item.label || (section === "New Assessment" && item.label === "Assessments") ? "nav active" : "nav"}><item.icon size={18} strokeWidth={1.7} /><span>{item.name ?? item.label}</span>{item.label === "Vulnerability Findings" && <em>{findingsToReview}</em>}</button>)}</nav>
      <div className="sidebottom"><a className="github-link" href="https://github.com/Cevastien/Web-Assessment-Workbench" target="_blank" rel="noreferrer" aria-label="Open our GitHub repository" title="GitHub"><IconBrandGithub size={20} strokeWidth={1.8} /></a><button className="auth-logout" onClick={() => void signOut()} title="Sign out" aria-label="Sign out"><IconLogout size={16} /><span>Sign out</span></button></div>
    </aside>

    <main><header className="topbar"><button className="mobilemenu" aria-label="Open navigation" onClick={() => setMobileNav(true)}><IconMenu2 size={18} /></button><div className="crumb">{titles[section]}</div></header>
      <div className="content">
        {section !== "Assessment Progress" && <div className="pagehead"><div><div className="eyebrow">WEBSITE SECURITY REVIEW</div><h1>{titles[section]}</h1><p>{section === "Dashboard" ? "See what needs attention." : section === "New Assessment" ? "Add a website and its ZAP report." : section === "Vulnerability Findings" ? "Review each issue and its suggested fix." : section === "Assessments" ? "See reports you have uploaded." : section === "Reports" ? "Open a summary of reviewed issues." : section === "Pentest activity" ? "See who uploaded reports and which pentests are complete." : "Manage your website and AI settings."}</p></div>{section !== "New Assessment" && section !== "Pentest activity" && <Button variant="primary" className="page-action" onClick={section === "Settings" ? openRegisterForm : startNewAssessment}><IconPlus size={18} />{section === "Settings" ? "Add website" : "New report"}</Button>}</div>}
        {notice && <div className={`notice${noticeError ? " error" : ""}`} role={noticeError ? "alert" : "status"}><span>{notice}</span><button className="notice-close" aria-label="Dismiss message" onClick={() => { setNotice(""); setNoticeError(false); }}><IconX size={15} /></button></div>}

        {section === "Dashboard" && <>
          <div className="stat-grid dashboard-stats">
            <article className="stat"><div>REPORTS <IconListDetails size={17} /></div><strong>{assessmentCounts.all}</strong></article>
            <article className="stat"><div>TO REVIEW <IconAlertTriangle size={17} /></div><strong>{findingsToReview}</strong></article>
            <article className="stat"><div>CONFIRMED <IconCircleCheck size={17} /></div><strong>{confirmedFindings}</strong></article>
          </div>
          <div className="sectionrow assessment-toolbar"><div><h2>Recent reports</h2></div><button className="textbutton" onClick={() => setSection("Assessments")}>See all <IconChevronRight size={15} /></button></div>
          <div className="table-tools"><InputGroup className="table-search-field"><InputGroupInput ref={assessmentSearchRef} type="search" aria-label="Search websites or reports" value={assessmentSearch} onChange={(event) => setAssessmentSearch(event.target.value)} placeholder="Search websites or reports" /><InputGroupAddon><IconSearch size={16} /></InputGroupAddon><InputGroupAddon align="inline-end" aria-label={`Keyboard shortcut ${shortcutModifier} K`}><Kbd>{shortcutModifier}</Kbd><Kbd>K</Kbd></InputGroupAddon></InputGroup><span className="result-count">{filteredAssessments.length} reports</span></div>
          {assessmentTable(filteredAssessments, true)}
        </>}

        {section === "Pentest activity" && <>
          <section className="panel activity-intro"><div className="eyebrow">TEAM PRACTICE</div><h2>Assign, practice, shortlist</h2><p>Choose a vulnerability, assign a classmate to present it, set a practice time, then record when the practice happens. Practiced items can be added to the final presentation pool. Older reports may show an unknown uploader; assignments still identify the presenter.</p></section>
          <div className="sectionrow"><h2>Vulnerabilities to practice</h2><span className="result-count">{practiceEntries.length} items</span></div>
          {practiceEntries.length ? <div className="practice-list">{practiceEntries.map(({ scan, title, rows, assignment }) => {
            const key = `${scan.id}:${title}`;
            const draft = practiceDrafts[key] ?? { presenter_email: assignment?.presenter_email ?? "", scheduled_for: localDateTimeValue(assignment?.scheduled_for), final_candidate: assignment?.final_candidate ?? false };
            const info = targetFor(scan);
            const riskOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, informational: 4, info: 4 };
            const topRisk = [...rows].sort((a, b) => (riskOrder[a.scanner_severity.toLowerCase()] ?? 5) - (riskOrder[b.scanner_severity.toLowerCase()] ?? 5))[0]?.scanner_severity ?? "Informational";
            return <article className="panel practice-row" key={key}>
              <div className="practice-vulnerability"><div><h3>{title}</h3><small>{info?.name ?? "Assessment"} · {rows.length} matching finding{rows.length === 1 ? "" : "s"}</small></div><span className={severityChipClass(topRisk)}>{displaySeverityLabel(topRisk)}</span></div>
              <div className="practice-controls"><label>Presenter<select value={draft.presenter_email} onChange={(event) => setPracticeDrafts((all) => ({ ...all, [key]: { ...draft, presenter_email: event.target.value } }))}><option value="">Choose a classmate</option>{workspaceMembers.map((member) => <option key={member.email} value={member.email}>{member.surname} · {member.email}</option>)}</select></label><label>Practice date and time<input type="datetime-local" value={draft.scheduled_for} onChange={(event) => setPracticeDrafts((all) => ({ ...all, [key]: { ...draft, scheduled_for: event.target.value } }))} /></label><div className="practice-actions"><button className="primary" type="button" disabled={!draft.presenter_email} onClick={() => void savePracticeAssignment(scan.id, title)}>{assignment ? "Save changes" : "Assign practice"}</button>{assignment && !assignment.conducted_at && <button className="secondary" type="button" onClick={() => void markPracticeConducted(assignment)}>Record practice now</button>}{assignment?.conducted_at && <span className="practice-conducted">Practiced {new Date(assignment.conducted_at).toLocaleString()} · recorded by {assignment.conducted_by_surname || "Unknown"}</span>}{assignment && <button className="table-action" type="button" disabled={!assignment.conducted_at} onClick={() => void toggleFinalCandidate(assignment)}>{assignment.final_candidate ? "Remove from final pool" : "Add to final pool"}</button>}</div></div>
              {assignment && <p className="practice-assignment-note">Assigned to <b>{assignment.presenter_surname}</b> by {assignment.assigned_by_surname}{assignment.scheduled_for ? ` · scheduled ${new Date(assignment.scheduled_for).toLocaleString()}` : " · no practice time set"}</p>}
            </article>;
          })}</div> : <p className="activity-empty-note">Import a ZAP report to list its vulnerabilities here.</p>}
          <div className="sectionrow activity-history-heading"><h2>Final presentation pool</h2><span className="result-count">{finalPracticeCandidates.length} selected</span></div>
          {finalPracticeCandidates.length ? <div className="final-pool-list">{finalPracticeCandidates.map(({ scan, title, assignment }) => <div className="final-pool-item" key={assignment!.id}><IconCircleCheck size={17} /><b>{title}</b><span>{targetFor(scan)?.name ?? "Assessment"} · Presenter: {assignment!.presenter_surname}</span></div>)}</div> : <p className="activity-empty-note">Practice a vulnerability first, then add the ones worth presenting to this shortlist.</p>}
          <div className="sectionrow activity-history-heading"><h2>Uploaded pentests</h2><span className="result-count">{scans.length} reports</span></div>
          <div className="sectionrow"><h2>Uploaded pentests</h2><span className="result-count">{scans.length} reports</span></div>
          {scans.length ? <div className="table-scroll"><table className="data-table activity-table">
            <caption className="sr-only">Pentest uploads, vulnerability types, and completion status</caption>
            <thead><tr><th>Target</th><th>Uploaded by</th><th>Uploaded</th><th>Vulnerability types</th><th>Review progress</th><th>Completion</th></tr></thead>
            <tbody>{scans.map((scan) => { const info = targetFor(scan); const rows = findingsFor(scan.id); const reviewed = rows.filter((item) => item.verification !== "needs_review").length; const types = [...new Set(rows.map((item) => item.category).filter(Boolean))]; return <tr key={scan.id}>
              <td><b>{info?.name ?? "Assessment"}</b><small>{info?.url ? new URL(info.url).hostname : scan.source}</small></td>
              <td><b>{scan.uploaded_by_surname || "Unknown"}</b><small>{scan.uploaded_by_email || "Uploader not recorded"}</small></td>
              <td>{new Date(scan.created_at).toLocaleString()}</td>
              <td><div className="activity-chips">{types.length ? types.slice(0, 5).map((type) => <span className="activity-type" key={type}>{type}</span>) : <span className="muted">No findings</span>}{types.length > 5 && <span className="activity-type">+{types.length - 5}</span>}</div></td>
              <td>{reviewed} / {rows.length} reviewed</td>
              <td>{scan.pentest_completed_at ? <><span className="pill completed"><i />Completed</span><small>by {scan.pentest_completed_by_surname || "Unknown"} · {new Date(scan.pentest_completed_at).toLocaleDateString()}</small></> : reviewed === rows.length ? <button className="table-action" onClick={() => void completePentest(scan)}>Mark complete</button> : <span className="pill needs-review"><i />In progress</span>}</td>
            </tr>; })}</tbody>
          </table></div> : <section className="panel empty-state"><div className="empty-icon"><IconClipboardList /></div><h2>No pentest activity yet</h2><p>When a tester imports their ZAP JSON, the uploader, vulnerability categories, and review progress will appear here.</p><button className="primary" onClick={startNewAssessment}><IconUpload size={16} /> Import a report</button></section>}
          <div className="sectionrow activity-history-heading"><h2>Recent activity</h2><span className="result-count">{activities.length} events</span></div>
          {activities.length ? <div className="table-scroll"><table className="data-table activity-table"><caption className="sr-only">Workspace visits, uploads, reviews, and completion events</caption><thead><tr><th>Person</th><th>Activity</th><th>Target / finding</th><th>Details</th><th>When</th></tr></thead><tbody>{activities.map((event) => <tr key={event.id}><td><b>{event.user_surname}</b><small>{event.user_email}</small></td><td>{({ visited_workspace: "Visited workspace", signed_in: "Signed in with Google", report_uploaded: "Uploaded ZAP report", finding_ai_reviewed: "Requested Groq review", finding_reviewed: `Marked ${String(event.details.decision ?? "reviewed").replaceAll("_", " ")}`, pentest_completed: "Completed pentest", report_deleted: "Removed report", practice_assigned: "Assigned vulnerability practice", practice_assignment_updated: "Updated practice assignment", practice_conducted: "Recorded practice session", final_candidate_selected: "Added final candidate", final_candidate_removed: "Removed final candidate" } as Record<string, string>)[event.action] ?? event.action}</td><td><b>{event.target_name || "Workspace"}</b>{event.finding_title && <small>{event.finding_title}</small>}</td><td>{event.action === "report_uploaded" ? `${String(event.details.findings_imported ?? 0)} findings · ${Array.isArray(event.details.vulnerability_types) ? event.details.vulnerability_types.slice(0, 3).join(", ") : ""}` : event.action.startsWith("practice_") || event.action.startsWith("final_candidate_") ? `${String(event.details.vulnerability_type ?? "")} · ${event.details.presenter_surname ? `Presenter: ${String(event.details.presenter_surname)}` : ""}` : event.action === "finding_reviewed" ? String(event.details.risk ?? "") : event.action === "pentest_completed" ? `${String(event.details.findings_reviewed ?? 0)} findings reviewed` : event.action === "report_deleted" ? `${String(event.details.findings_deleted ?? 0)} findings removed` : event.action === "finding_ai_reviewed" ? "Groq" : event.action === "visited_workspace" ? "Dashboard session" : "Google sign-in"}</td><td>{event.created_at ? new Date(event.created_at).toLocaleString() : "—"}</td></tr>)}</tbody></table></div> : <p className="activity-empty-note">Visits and review actions will be recorded here as the team uses the workspace.</p>}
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
          <div className="assessment-controls"><div className="filter-tabs" aria-label="Filter assessments">{["All", "Processing", "Needs Review", "Completed", "Failed"].map((filter) => <button key={filter} className={assessmentFilter === filter ? "selected" : ""} onClick={() => setAssessmentFilter(filter)}>{filter}{filter === "All" ? ` (${assessmentCounts.all})` : ` (${filter === "Needs Review" ? assessmentCounts.needsReview : filter === "Processing" ? assessmentCounts.processing : filter === "Completed" ? assessmentCounts.completed : assessmentCounts.failed})`}</button>)}</div><InputGroup className="target-search-field"><InputGroupInput ref={assessmentSearchRef} type="search" aria-label="Search targets" value={assessmentSearch} onChange={(event) => setAssessmentSearch(event.target.value)} placeholder="Search target..." /><InputGroupAddon><IconSearch size={16} /></InputGroupAddon><InputGroupAddon align="inline-end" aria-label={`Keyboard shortcut ${shortcutModifier} K`}><Kbd>{shortcutModifier}</Kbd><Kbd>K</Kbd></InputGroupAddon></InputGroup></div>
          {assessmentTable(filteredAssessments)}
          <div className="table-footer">Showing {filteredAssessments.length} of {scans.length} assessments</div>
        </>}

        {section === "Vulnerability Findings" && <>
          <div className="finding-controls"><InputGroup className="finding-search-field"><InputGroupInput ref={findingSearchRef} type="search" aria-label="Search issues or pages" value={findingSearch} onChange={(event) => { setFindingPage(1); setFindingSearch(event.target.value); }} placeholder="Search issues or pages..." /><InputGroupAddon><IconSearch size={16} /></InputGroupAddon><InputGroupAddon align="inline-end" aria-label={`Keyboard shortcut ${shortcutModifier} K`}><Kbd>{shortcutModifier}</Kbd><Kbd>K</Kbd></InputGroupAddon></InputGroup><FilterDropdown label="Filter by risk" value={findingSeverityFilter} icon={<IconFilter size={16} />} onChange={(value) => { setFindingPage(1); setFindingSeverityFilter(value); }} options={[{ label: "Any risk level", value: "Any risk level" }, ...["Critical", "High", "Medium", "Low", "Informational"].map((risk) => ({ label: risk, value: risk }))]} /><FilterDropdown label="Filter by review" value={findingReviewFilter} onChange={(value) => { setFindingPage(1); setFindingReviewFilter(value); }} options={[{ label: "Any status", value: "Any status" }, { label: "To review", value: "needs_review" }, { label: "Confirmed", value: "confirmed" }, { label: "Not an issue", value: "rejected" }]} /></div>
          {(findingPathFilter || findingScanFilter) && <div className="finding-filter"><span>{findingScanFilter ? `Showing findings from ${scans.find((scan) => scan.id === findingScanFilter)?.source ?? "selected assessment"}` : `Showing findings for ${findingPathFilter}`}</span><button className="textbutton" onClick={() => { setFindingPage(1); setFindingPathFilter(""); setFindingScanFilter(""); }}>Clear assessment filter</button></div>}
          {selectedFinding ? <><button className="back-link" onClick={() => setSelectedFindingId("")}><IconArrowLeft size={16} /> Back to findings</button>{renderFindingCard(selectedFinding)}</> : filteredFindings.length ? <>
            <div className="finding-table-heading"><div><h2>Issues found</h2></div></div>
            <div className="table-scroll">
              <table className="data-table findings-table">
                <caption className="sr-only">Website issues and review status</caption>
                <thead><tr><th scope="col">Issue</th><th scope="col">Risk</th><th scope="col">Page or file</th><th scope="col">Review</th><th scope="col">Details</th></tr></thead>
                <tbody>{paginatedFindings.map((item) => {
                  const suggestedSeverity = item.ai_analysis?.result.suggested_severity;
                  const displaySeverity = suggestedSeverity && suggestedSeverity !== "unknown" ? suggestedSeverity : item.scanner_severity;
                  const displaySeverityText = displaySeverityLabel(displaySeverity);
                  return <tr key={item.id}>
                    <td><b title={item.title}>{item.title}</b><small title={`${item.category}${Boolean(item.classification.cwe) ? ` · CWE ${String(item.classification.cwe)}` : ""}`}>{item.category}{Boolean(item.classification.cwe) ? ` · CWE ${String(item.classification.cwe)}` : ""}</small></td>
                    <td><span className={severityChipClass(displaySeverity)}>{displaySeverityText}</span></td>
                    <td className="endpoint-cell" title={item.url}>{item.url}</td>
                    <td><span className={`decision ${item.verification}`}>{item.verification === "needs_review" ? "To review" : item.verification === "rejected" ? "Not an issue" : "Confirmed"}</span></td>
                    <td><button className="table-action" onClick={() => setSelectedFindingId(item.id)}>Open</button></td>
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

        {section === "Reports" && (scans.length ? <>
          <div className="table-tools"><InputGroup className="table-search-field"><InputGroupInput ref={reportSearchRef} type="search" aria-label="Search websites or reports" value={reportSearch} onChange={(event) => setReportSearch(event.target.value)} placeholder="Search websites or reports" /><InputGroupAddon><IconSearch size={16} /></InputGroupAddon><InputGroupAddon align="inline-end" aria-label={`Keyboard shortcut ${shortcutModifier} K`}><Kbd>{shortcutModifier}</Kbd><Kbd>K</Kbd></InputGroupAddon></InputGroup><span className="result-count">{filteredReports.length} reports</span></div>
          {filteredReports.length ? <div className="table-scroll"><table className="data-table reports-table">
            <caption className="sr-only">Reports and assessment status</caption>
            <thead><tr><th scope="col">Report</th><th scope="col">Status</th><th scope="col">Findings</th><th scope="col">Needs review</th><th scope="col">Confirmed</th><th scope="col">Created</th><th scope="col">Actions</th></tr></thead>
            <tbody>{filteredReports.map((scan) => { const stats = statsFor(scan); const info = targetFor(scan); return <tr key={scan.id}>
              <td><b>{info?.name ?? "Final report"}</b><small>{scan.source}</small></td>
              <td><span className={`pill ${stats.status.toLowerCase().replaceAll(" ", "-")}`}><i />{stats.status}</span></td>
              <td>{scan.findings_count}</td><td>{stats.needsReview}</td><td>{stats.rows.filter((item) => item.verification === "confirmed").length}</td>
              <td>{new Date(scan.created_at).toLocaleDateString()}</td>
              <td><div className="row-actions"><a className="table-action" href={`${API}/reports/${scan.id}/pdf`} target="_blank" rel="noreferrer">Open PDF</a><button className="table-action" onClick={() => { setDeleteAuditTarget(scan); setClearAuditConfirmText(""); }}>Clear</button></div></td>
            </tr>; })}</tbody>
          </table></div> : <div className="table-empty">No reports match “{reportSearch}”.</div>}
        </> : <section className="panel empty-state"><GridBackground /><div className="empty-icon"><IconFileText /></div><h2>No reports available</h2><p>Import scanner evidence and review findings before opening an assessment report.</p><button className="primary" onClick={startNewAssessment}><IconUpload size={16} /> New report</button></section>)}

        {section === "Settings" && <>
          <div className="settings-tabs"><button className={settingsView === "Target & scope" ? "selected" : ""} onClick={() => setSettingsView("Target & scope")}>Website</button><button className={settingsView === "AI provider" ? "selected" : ""} onClick={() => setSettingsView("AI provider")}>AI</button><button className={settingsView === "Connected services" ? "selected" : ""} onClick={() => setSettingsView("Connected services")}>Services</button><button className={settingsView === "Appearance" ? "selected" : ""} onClick={() => setSettingsView("Appearance")}>Appearance</button></div>
          {settingsView === "Appearance" && <section className="panel appearance-settings"><div className="eyebrow">DISPLAY</div><h2>Theme</h2><p>Choose light, dark, or match your device.</p><div className="theme-toggle" role="group" aria-label="Color theme">{(["light", "dark", "system"] as const).map((preference) => <button key={preference} type="button" className={themePreference === preference ? "selected" : ""} aria-pressed={themePreference === preference} onClick={() => chooseTheme(preference)}>{preference[0].toUpperCase() + preference.slice(1)}</button>)}</div></section>}
          {settingsView === "Target & scope" && <>
            {targets.length > 1 && <label className="target-selector">Selected target<select value={registered?.id ?? ""} onChange={(event) => setRegistered(targets.find((item) => item.id === event.target.value) ?? null)}>{targets.map((item) => <option key={item.id} value={item.id}>{item.name} · {new URL(item.url).hostname}</option>)}</select></label>}
            {registered ? <><section className="panel target-card"><div className="target-card-head"><div className="target-symbol"><img className="logo-avatar" src="/brand/continental-avatar.svg" alt="" /></div><div><h2>{registered.name}</h2><a href={registered.url} target="_blank" rel="noreferrer">{registered.url}</a></div><span className="status connected"><i />Authorization recorded</span></div><div className="target-details">{!DEMO_MODE && <div><b>CONTACT</b><span>{registered.owner_contact}</span></div>}{registered.application_description && <div><b>WEBSITE</b><span>{registered.application_description}</span></div>}<div><b>PAGES TO CHECK</b><span>{registered.in_scope.join(", ")}</span></div>{registered.out_of_scope.length > 0 && <div><b>PAGES TO SKIP</b><span>{registered.out_of_scope.join(", ")}</span></div>}</div><div className="target-callout"><IconLock size={15} />Only the pages listed above are included.</div></section>
              </> : <section className="panel empty-state"><GridBackground /><div className="empty-icon"><IconGlobe /></div><h2>No websites added</h2><p>Add your website before uploading a report.</p><button className="primary" onClick={openRegisterForm}><IconPlus size={16} /> Add website</button></section>}
          </>}
          {settingsView === "Connected services" && <><div className="service-toolbar"><p>Status updates every 15 seconds.</p><button className="secondary" onClick={() => void refreshHealth()}><IconRefresh size={15} /> Refresh</button></div><div className="service-grid">{services.map((service) => { const value = health?.services[service.key]; return <article className="service" key={service.key}><service.icon size={18} /><div className="servicetext"><b>{service.name}</b><small>{value?.detail ?? "Checking connection…"}</small></div><span className={`status ${value?.status ?? "starting"}`}><i />{value?.status === "ready" ? "Ready for JSON Import" : value?.status ?? "starting"}</span></article>; })}</div><div className="footnote"><IconLock size={16} /><span>A green status means the service responded recently.</span></div></>}
          {settingsView === "AI provider" && <section className="panel ai-provider-settings"><div className="eyebrow">AI REVIEW SETTINGS</div><h2>Groq</h2><p>AI uses Groq only when you request a finding review.</p><label>Groq API key<input type="password" autoComplete="off" spellCheck={false} value={groqApiKey} onChange={(event) => { setGroqApiKey(event.target.value); setGroqTestResult(""); setGroqTestError(""); }} placeholder="Paste your Groq API key" /><small><a href="https://console.groq.com/keys" target="_blank" rel="noreferrer">Get your personal Groq API key</a></small></label><div className="btn-row"><button type="button" className="secondary" disabled={groqTestBusy || !groqApiKey.trim()} onClick={() => void testGroqConnection()}>{groqTestBusy ? "Testing Groq…" : "Test Groq connection"}</button><button type="button" className="primary" disabled={!aiSettingsReady || !groqApiKey.trim()} onClick={saveAiProviderSettings}>Save</button></div>{groqTestResult && <p className="groq-test-result success" role="status">{groqTestResult}</p>}{groqTestError && <p className="groq-test-result error" role="alert">{groqTestError}</p>}<div className="footnote groq-key-guide"><IconLock size={16} /><span><strong>For each tester:</strong> Sign in to Groq Console, create your own API key, paste it here, then select <b>Test Groq connection</b> and <b>Save</b>. Never share or commit your key. It stays in this browser tab’s session and is sent over HTTPS only for a connection test or AI review.</span></div></section>}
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
        {formMode === "assessment" && <label className="report-picker"><span>OWASP ZAP JSON report <small>Choose a .json file exported from ZAP.</small></span><input type="file" accept=".json,application/json" required onChange={(event) => setAssessmentFile(event.target.files?.[0] ?? null)} />{assessmentFile && <small className="selected-file">{assessmentFile.name}</small>}</label>}
        {notice && <div className="formerror" role="alert">{formMode === "assessment" && noticeError && aiError ? "The AI is unavailable. The report can still be imported and findings reviewed." : notice}</div>}
        <div className="modalactions"><button type="button" className="secondary" disabled={busy} onClick={() => { setShowForm(false); if (setupImportOpen) setSetupImportOpen(false); }}>Cancel</button><button className="primary" disabled={busy || !target.authorized || (formMode === "assessment" && !assessmentFile)}>{busy ? formMode === "assessment" ? "Saving & importing…" : DEMO_MODE ? "Saving…" : "Checking…" : formMode === "assessment" ? selectedAssessmentTarget ? "Import report" : "Save & import" : DEMO_MODE ? "Save preview target" : "Save website"}</button></div>
      </form>
    </div>}

    {deleteAuditTarget && <div className="modal-backdrop" role="presentation">
      <section className="modal" role="alertdialog" aria-modal="true" aria-labelledby="clear-audit-title">
        <div className="modalhead"><div><div className="eyebrow">CLEAR IMPORTED AUDIT</div><h2 id="clear-audit-title">Remove this audit and its findings?</h2></div><button type="button" className="close" aria-label="Close" onClick={() => { setDeleteAuditTarget(null); setClearAuditConfirmText(""); }}><IconX /></button></div>
        <p className="formintro">This permanently removes <b>{deleteAuditTarget.findings_count} findings</b> from {targetFor(deleteAuditTarget)?.name ?? "the selected target"}, including AI explanations and Confirm/Reject decisions. It does not remove the target or other audits.</p>
        <label className="clear-confirm-label">Type <strong>{deleteConfirmationName}</strong> to confirm<input autoComplete="off" spellCheck={false} value={clearAuditConfirmText} onChange={(event) => setClearAuditConfirmText(event.target.value)} /></label>
        {noticeError && notice && <div className="formerror" role="alert">{notice}</div>}
        <div className="modalactions"><button type="button" className="secondary" disabled={busy} onClick={() => { setDeleteAuditTarget(null); setClearAuditConfirmText(""); }}>Cancel</button><button type="button" className="clear-audit" disabled={busy || !canClearAudit} onClick={() => void clearAudit(deleteAuditTarget)}>{busy ? "Clearing…" : "Clear audit and findings"}</button></div>
      </section>
    </div>}

    {aiSettingsReady && !groqSetupComplete && !setupImportOpen && <div className="groq-onboarding-backdrop">
      <section className="groq-onboarding-dialog" role="dialog" aria-modal="true" aria-labelledby="groq-setup-title" aria-describedby="groq-setup-description">
        <div className="eyebrow">FIRST-TIME SETUP · STEP {setupStep} OF 3</div>
        <h2 id="groq-setup-title">{setupStep === 1 ? "Connect your personal Groq key" : setupStep === 2 ? "Prepare your ZAP report" : "Import your report"}</h2>
        <p id="groq-setup-description">Complete each step in order. Your progress is saved for this browser session.</p>
        <div className="setup-progress" aria-label={`Step ${setupStep} of 3`}><span className="done">✓ 1. Groq key</span><span className={setupStep > 1 ? "done" : "current"}>{setupStep > 1 ? "✓" : "2."} ZAP JSON</span><span className={setupStep > 2 ? "done" : setupStep === 3 ? "current" : ""}>{setupStep > 2 ? "✓" : "3."} Upload</span></div>
        {setupStep === 1 && <div className="groq-setup-steps single-step">
          <article><b>1. Create and save a private API key</b><p>Open Groq Console, sign in, select <b>API Keys</b> in the left menu, click <b>Create API Key</b>, give it a name, create it, then copy it. Save it in a private password manager before leaving the page.</p><a href="https://console.groq.com/keys" target="_blank" rel="noreferrer">Open Groq API Keys ↗</a><label htmlFor="groq-onboarding-key">Paste your personal Groq API key<input id="groq-onboarding-key" type="password" autoComplete="new-password" spellCheck={false} value={groqApiKey} onChange={(event) => { setGroqApiKey(event.target.value); setGroqTestResult(""); setGroqTestError(""); }} placeholder="Paste your personal key" /></label></article>
        </div>}
        {setupStep === 2 && <div className="groq-setup-steps single-step"><article><b>2. Install ZAP and export your own JSON</b><p><a href="https://www.zaproxy.org/download/" target="_blank" rel="noreferrer">Download OWASP ZAP Desktop ↗</a>. In ZAP choose <b>Quick Start → Automated Scan</b>, enter only a website you own or have explicit written permission to test, click <b>Attack</b>, and wait for the scan.</p><p>Then choose <b>Report → Generate Report… → Traditional JSON Report</b>, select the site, choose a save location, and generate the report. <a href="https://www.zaproxy.org/docs/desktop/addons/report-generation/" target="_blank" rel="noreferrer">Open the ZAP report guide ↗</a></p><label className="setup-check"><input type="checkbox" checked={setupZapInstalled} onChange={(event) => { setSetupZapInstalled(event.target.checked); window.sessionStorage.setItem("web-assessment-zap-installed", String(event.target.checked)); }} /> I installed or already have OWASP ZAP.</label><label className="setup-check"><input type="checkbox" checked={setupAuthorized} onChange={(event) => { setSetupAuthorized(event.target.checked); window.sessionStorage.setItem("web-assessment-test-authorized", String(event.target.checked)); }} /> I have permission to test the website I will report.</label><label className="setup-check"><input type="checkbox" checked={setupJsonReady} onChange={(event) => { setSetupJsonReady(event.target.checked); window.sessionStorage.setItem("web-assessment-zap-json-ready", String(event.target.checked)); }} /> I exported my own ZAP JSON report.</label></article></div>}
        {setupStep === 3 && <div className="groq-setup-steps single-step"><article><b>3. Upload and confirm</b><p>Your own report will be recorded under your school email surname (<b>{userSurname || "your surname"}</b>). After import, use <b>Pentest activity</b> in the sidebar to track your upload, vulnerability categories, review progress, and completion.</p><p>The workspace is shared: other signed-in testers can see uploaded reports and activity. Do not upload private or unauthorized data.</p><div className="setup-confirmation"><IconCircleCheck size={18} /> Groq key tested · ZAP report checklist completed</div></article></div>}
        {groqTestError && <p className="groq-onboarding-error" role="alert">{groqTestError}</p>}
        {setupStep === 1 ? <button type="button" className="primary groq-onboarding-continue" disabled={groqTestBusy || !groqApiKey.trim()} onClick={() => void finishGroqSetup()}>{groqTestBusy ? "Checking your key…" : "Test key and continue"}</button> : setupStep === 2 ? <button type="button" className="primary groq-onboarding-continue" disabled={!setupZapInstalled || !setupAuthorized || !setupJsonReady} onClick={() => { setSetupStep(3); window.sessionStorage.setItem(SETUP_STEP_SESSION_KEY, "3"); }}>Continue to upload</button> : <button type="button" className="primary groq-onboarding-continue" onClick={openSetupImport}>Choose my ZAP JSON report</button>}
        {setupStep > 1 && <button type="button" className="secondary setup-back" onClick={() => { const previous = setupStep - 1; setSetupStep(previous); window.sessionStorage.setItem(SETUP_STEP_SESSION_KEY, String(previous)); }}>Back</button>}
        <p className="groq-onboarding-privacy">Never share or commit your Groq key. It stays in this browser tab’s session, is removed when you sign out, and is sent over HTTPS only for a connection test or AI review.</p>
      </section>
    </div>}
  </div>;
}
