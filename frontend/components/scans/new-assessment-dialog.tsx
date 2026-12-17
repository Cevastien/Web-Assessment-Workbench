"use client";
import { WorkbenchSelect } from "@/components/workbench-select";

import { useEffect, useRef, useState } from "react";
import { ArrowRight, Check, ChevronDown, FolderSearch, Globe, LoaderCircle, Radar, ShieldCheck, SlidersHorizontal, X, Zap } from "lucide-react";
import { normalizeScanUrl, scanPresets, scanTools, toggleScanTool, type ScanSetup, type ScanType, type ToolId } from "@/lib/scan-config";
import styles from "./new-assessment-dialog.module.css";

export function NewAssessmentDialog({ initial, busy, error, onClose, onStart }: {
  initial?: Partial<ScanSetup>;
  busy: boolean; error: string; onClose: () => void; onStart: (setup: ScanSetup) => Promise<void>;
}) {
  const [url, setUrl] = useState(initial?.url ?? "");
  const [type, setType] = useState<ScanType>(initial?.type ?? "standard");
  const [tools, setTools] = useState<ToolId[]>(initial?.tools ?? scanPresets.find(preset => preset.id === (initial?.type ?? "standard"))!.tools);
  const [depth, setDepth] = useState(initial?.depth ?? 2);
  const [children, setChildren] = useState(initial?.children ?? 10);
  const [excluded, setExcluded] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [formError, setFormError] = useState("");
  const [urlError, setUrlError] = useState("");
  const form = useRef<HTMLFormElement>(null);
  const closeRef = useRef(onClose);
  const busyRef = useRef(busy);
  useEffect(() => { closeRef.current = onClose; busyRef.current = busy; }, [onClose, busy]);
  useEffect(() => {
    const previousFocus = document.activeElement as HTMLElement | null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    if (window.matchMedia("(pointer: fine)").matches) form.current?.querySelector<HTMLInputElement>("#scan-url")?.focus();
    function keydown(event: KeyboardEvent) {
      if (event.defaultPrevented || document.querySelector('[role="listbox"]')) return;
      if (event.key === "Escape" && !busyRef.current) closeRef.current();
      if (event.key !== "Tab") return;
      const nodes = Array.from(form.current?.querySelectorAll<HTMLElement>("button:not(:disabled),input:not(:disabled),select,textarea,summary") ?? []).filter(node => node.getClientRects().length);
      if (!nodes.length) return;
      if (event.shiftKey && document.activeElement === nodes[0]) { event.preventDefault(); nodes[nodes.length - 1].focus(); }
      else if (!event.shiftKey && document.activeElement === nodes[nodes.length - 1]) { event.preventDefault(); nodes[0].focus(); }
    }
    document.addEventListener("keydown", keydown);
    return () => { document.body.style.overflow = previousOverflow; document.removeEventListener("keydown", keydown); previousFocus?.focus(); };
  }, []);

  function choosePreset(value: ScanType) {
    setType(value);
    if (value === "custom") return;
    const preset = scanPresets.find(preset => preset.id === value)!;
    setTools(preset.tools); setDepth(preset.depth); setChildren(preset.children);
  }
  const active = tools.includes("sqli");
  const probing = tools.includes("dir_bruter");
  const icons = { crawler: Globe, nmap: Radar, zap: ShieldCheck, sqli: Zap, dir_bruter: FolderSearch };

  return <div className={styles.overlay} onMouseDown={event => { if (event.target === event.currentTarget && !busy) onClose(); }}>
    <form ref={form} className={styles.dialog} role="dialog" aria-modal="true" aria-labelledby="new-scan-title" onSubmit={async event => {
      event.preventDefault(); setFormError("");
      try {
        const normalized = normalizeScanUrl(url);
        const exclusions = excluded.split("\n").map(value => value.trim()).filter(Boolean).map(value => new URL(value, normalized).href);
        if (exclusions.some(value => new URL(value).origin !== new URL(normalized).origin)) throw new Error("Pages to skip must belong to the same website.");
        if (!authorized) throw new Error("Confirm that you have permission to assess this website.");
        await onStart({ url: normalized, type, tools, depth, children, excluded: exclusions });
      } catch (error) { setFormError(error instanceof Error ? error.message : "Check the website URL and try again."); }
    }}>
      <header className={styles.header}><div><span className={styles.eyebrow}>WEBSITE ASSESSMENT</span><h2 id="new-scan-title">New scan</h2><p>Enter a website and choose your scan.</p></div><button className={styles.close} type="button" aria-label="Close new scan" disabled={busy} onClick={onClose}><X size={20} /></button></header>
      <div className={styles.body}>
        <label className={styles.label} htmlFor="scan-url">Website URL</label>
        <div className={styles.url} aria-invalid={Boolean(urlError)}><Globe size={19} /><input id="scan-url" name="url" type="text" inputMode="url" autoComplete="url" spellCheck={false} placeholder="https://your-website.com" value={url} aria-invalid={Boolean(urlError)} aria-describedby={urlError ? "scan-url-help scan-url-error" : "scan-url-help"} onBlur={() => { if (!url.trim()) return; try { normalizeScanUrl(url); setUrlError(""); } catch (error) { setUrlError(error instanceof Error ? error.message : "Enter a valid website URL."); } }} onChange={event => { setUrl(event.target.value); setUrlError(""); }} required disabled={busy} /></div>
        {urlError && <p id="scan-url-error" className={styles.fieldError} role="alert">{urlError}</p>}
        <p id="scan-url-help" className={styles.hint}>The scan stays within this website’s approved scope. AI analysis runs automatically afterward.</p>
        <fieldset className={styles.fieldset}><legend>Scan type</legend><div className={styles.presets}>
          {scanPresets.map(preset => <label key={preset.id} className={`${styles.preset} ${type === preset.id ? styles.selected : ""}`}>
            <input type="radio" name="scan-type" value={preset.id} checked={type === preset.id} onChange={() => choosePreset(preset.id)} disabled={busy} />
            <span className={styles.presetTitle}>{preset.name}{type === preset.id && <Check size={15} />}</span><span>{preset.description}</span>
          </label>)}
        </div></fieldset>
        <fieldset className={styles.fieldset}><legend>Included tools <span>{tools.length} selected</span></legend><div className={styles.tools}>
          {scanTools.map(tool => { const Icon = icons[tool.id]; const checked = tools.includes(tool.id); return <label key={tool.id} className={`${styles.tool} ${checked ? styles.toolSelected : ""}`}>
            <input type="checkbox" checked={checked} disabled={busy || tool.id === "crawler"} onChange={() => { setType("custom"); setTools(toggleScanTool(tools, tool.id)); }} />
            <Icon size={18} /><span><b>{tool.name}{tool.active && <em>Active</em>}</b><small>{tool.description}</small></span>{tool.id === "crawler" && <span className={styles.required}>Required</span>}
          </label>; })}
        </div></fieldset>
        <details className={styles.advanced}><summary><SlidersHorizontal size={16} />Advanced options<ChevronDown size={16} /></summary><div className={styles.advancedBody}>
          <div className={styles.optionGrid}><label>Crawl depth<WorkbenchSelect value={depth} onValueChange={nextValue => { setDepth(Number(nextValue)); setType("custom"); }} disabled={busy}>{[1,2,3].map(value => <option key={value} value={value}>{value} link level{value > 1 ? "s" : ""}</option>)}</WorkbenchSelect></label><label>Child pages per node<input type="number" min={1} max={10} value={children} onChange={event => { setChildren(Number(event.target.value)); setType("custom"); }} required disabled={busy} /></label></div>
          <label>Pages to skip <span>Optional · one path or URL per line</span><textarea value={excluded} onChange={event => setExcluded(event.target.value)} rows={2} placeholder={"/logout\n/billing"} disabled={busy} /></label>
        </div></details>
        <label className={styles.consent}><input type="checkbox" checked={authorized} onChange={event => setAuthorized(event.target.checked)} required disabled={busy} /><span>I own this website or have permission to run the selected checks.{active && <small>This includes active SQL injection tests.</small>}{probing && <small>Directory discovery sends up to 40 requests to common paths.</small>}</span></label>
        {(formError || error) && <div className={styles.error} role="alert">{formError || error}</div>}
      </div>
      <footer className={styles.footer}><span>{tools.length} tools · {active || probing ? "Includes active checks" : "No active attack tests"}</span><div><button type="button" className={styles.cancel} onClick={onClose} disabled={busy}>Cancel</button><button type="submit" className={styles.start} disabled={busy || !url.trim() || !authorized}>{busy ? <LoaderCircle size={17} className={styles.spinner} /> : <ArrowRight size={17} />}{busy ? "Starting scan…" : "Start scan"}</button></div></footer>
    </form>
  </div>;
}
