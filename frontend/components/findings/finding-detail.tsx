"use client";

import * as React from "react";
import { Check, ChevronDown, Copy, Sparkles, X } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";

export type Decision = "confirmed" | "false_positive" | "accepted_risk" | "needs_info";

export type Finding = {
  id: string;
  title: string;
  severity: "informational" | "low" | "medium" | "high" | "critical";
  status: "to_review" | Decision;
  url: string;
  cwe?: string;
  detectedAt?: string;
  uploadedBy?: string;
  assessorNote?: string;
  verdict: {
    summary: string;
    suggested?: Decision;
    confidence?: "low" | "medium" | "high";
  };
  whatFound?: string;
  whyItMatters?: string;
  howMatched?: string;
  fix: { kind: "NO_FIX" | "PATCH" | "UNVERIFIED"; text?: string; standardGuidance?: string };
  verifySteps: string[];
  zapEvidence?: string;
  repo?: { name?: string; branch?: string; commit?: string; note?: string };
  hasCodeEvidence?: boolean;
  canLoadCodeEvidence?: boolean;
};

const DECISION_LABEL: Record<Decision, string> = {
  confirmed: "Confirmed",
  false_positive: "False positive",
  accepted_risk: "Accepted risk",
  needs_info: "Needs more info",
};

const SEVERITY_STYLE: Record<Finding["severity"], string> = {
  informational: "finding-severity-info",
  low: "finding-severity-low",
  medium: "finding-severity-medium",
  high: "finding-severity-high",
  critical: "finding-severity-critical",
};

export function FindingDetail({
  finding,
  onDecide,
  onViewAutoFix,
  onViewCodeEvidence,
}: {
  finding: Finding;
  onDecide?: (decision: Decision, note: string) => void;
  onViewAutoFix?: () => void;
  onViewCodeEvidence?: () => void;
}) {
  const [decision, setDecision] = React.useState<Decision | "">(
    finding.status === "to_review" ? "" : finding.status,
  );
  const [note, setNote] = React.useState(finding.assessorNote || "");
  const [checked, setChecked] = React.useState<Record<number, boolean>>({});

  React.useEffect(() => {
    setDecision(finding.status === "to_review" ? "" : finding.status);
    setNote(finding.assessorNote || "");
  }, [finding.id, finding.status, finding.assessorNote]);

  const done = Object.values(checked).filter(Boolean).length;
  const save = (value?: Decision) => {
    const selected = value || decision;
    if (selected) onDecide?.(selected, note);
  };
  const hasRepoDetails = Boolean(finding.repo?.name || finding.repo?.branch || finding.repo?.commit || finding.repo?.note);

  return (
    <div className="finding-detail-component panel">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <h1 className="text-2xl font-semibold tracking-tight">{finding.title}</h1>
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="outline" className={cn("finding-detail-badge", SEVERITY_STYLE[finding.severity])}>{finding.severity}</Badge>
            <Badge variant="secondary" className={`finding-detail-badge ${finding.status === "to_review" ? "finding-status-review" : "finding-status-closed"}`}>{finding.status === "to_review" ? "To review" : DECISION_LABEL[finding.status]}</Badge>
            {finding.fix.kind === "NO_FIX" && <Badge variant="outline" className="finding-detail-badge finding-status-neutral">No fix needed</Badge>}
            {finding.fix.kind === "UNVERIFIED" && <Badge variant="outline" className="finding-detail-badge finding-status-review">Fix unverified</Badge>}
          </div>
        </div>
        <div className="flex gap-2">
          <Button size="sm" onClick={() => save("confirmed")}><Check className="size-4" /> Confirm</Button>
          <Button size="sm" variant="outline" onClick={() => save("false_positive")}><X className="size-4" /> False positive</Button>
        </div>
      </header>

      <div className="flex items-center gap-2 rounded-md border bg-muted/30 px-3 py-2">
        <code className="flex-1 break-all font-mono text-xs text-muted-foreground">{finding.url}</code>
        <Button size="icon" variant="ghost" className="size-7" aria-label="Copy URL" onClick={() => void navigator.clipboard.writeText(finding.url)}><Copy className="size-4" /></Button>
      </div>

      <div className="flex flex-wrap items-center gap-4 rounded-md border border-violet-500/30 bg-violet-500/10 px-4 py-3">
        <Sparkles className="size-5 shrink-0 text-violet-300" />
        <p className="min-w-[220px] flex-1 text-sm">
          <span className="font-medium text-violet-200">Groq’s take: </span>
          <span className="text-muted-foreground">{finding.verdict.summary}</span>
        </p>
        <p className="text-right text-xs text-muted-foreground">
          {finding.verdict.suggested ? "Suggested" : "AI recommendation"}
          <span className="block text-sm font-medium text-violet-200">
            {finding.verdict.suggested ? DECISION_LABEL[finding.verdict.suggested] : "No decision returned"}
            {finding.verdict.confidence ? ` · ${finding.verdict.confidence} confidence` : ""}
          </span>
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_320px]">
        <Tabs defaultValue="summary" className="min-w-0 flex-col finding-detail-tabs">
          <TabsList>
            <TabsTrigger value="summary">Summary</TabsTrigger>
            <TabsTrigger value="evidence">Evidence</TabsTrigger>
            <TabsTrigger value="fix">Fix</TabsTrigger>
          </TabsList>

          <TabsContent value="summary" className="space-y-6 pt-4">
            <section className="space-y-2">
              <h2 className="text-sm font-medium">What Groq found</h2>
              <p className="max-w-prose text-sm leading-6 text-muted-foreground">{finding.whatFound || "No AI explanation is saved for this finding."}</p>
            </section>
            {finding.whyItMatters && <Disclosure title="Why this matters">{finding.whyItMatters}</Disclosure>}
            {finding.howMatched && <Disclosure title="How Groq matched the evidence">{finding.howMatched}</Disclosure>}

            <Separator />

            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-medium">Verify it yourself</h2>
                <span className="text-xs text-muted-foreground">{done} of {finding.verifySteps.length} done</span>
              </div>
              {finding.verifySteps.length ? <ul className="space-y-2">
                {finding.verifySteps.map((step, i) => <li key={i} className="flex items-start gap-2">
                  <Checkbox id={`step-${finding.id}-${i}`} checked={!!checked[i]} onCheckedChange={(v) => setChecked((current) => ({ ...current, [i]: v === true }))} className="mt-0.5" />
                  <Label htmlFor={`step-${finding.id}-${i}`} className="text-sm font-normal leading-5 text-muted-foreground">{step}</Label>
                </li>)}
              </ul> : <p className="text-sm text-muted-foreground">Groq did not return human verification steps for this finding.</p>}
            </section>
          </TabsContent>

          <TabsContent value="evidence" className="space-y-6 pt-4">
            <section className="space-y-2">
              <h2 className="text-sm font-medium">ZAP report</h2>
              {finding.zapEvidence ? <pre className="overflow-x-auto rounded-md border bg-muted/30 p-3 font-mono text-xs text-muted-foreground">{finding.zapEvidence}</pre> : <p className="text-sm text-muted-foreground">No ZAP evidence text was recorded.</p>}
            </section>
            {hasRepoDetails && <section className="space-y-2">
              <h2 className="text-sm font-medium">Repository</h2>
              <p className="break-all font-mono text-xs text-muted-foreground">{[finding.repo?.name, finding.repo?.branch, finding.repo?.commit?.slice(0, 7)].filter(Boolean).join(" · ")}</p>
              {finding.repo?.note && <p className="text-sm text-muted-foreground">{finding.repo.note}</p>}
              {finding.canLoadCodeEvidence && <Button size="sm" variant="outline" onClick={onViewCodeEvidence}>{finding.hasCodeEvidence ? "View code evidence" : "Load code evidence"}</Button>}
            </section>}
          </TabsContent>

          <TabsContent value="fix" className="space-y-4 pt-4">
            <p className="max-w-prose text-sm leading-6 text-muted-foreground">
              {finding.fix.kind === "NO_FIX" ? "Groq marked this finding as not requiring a code change." : finding.fix.text || "Groq did not return a fix that can be verified from the available evidence."}
            </p>
            {finding.fix.kind !== "NO_FIX" && <Button size="sm" onClick={onViewAutoFix}><Sparkles className="size-4" /> {finding.fix.kind === "PATCH" ? "View AutoFix" : "Generate AI fix"}</Button>}
            {finding.fix.standardGuidance && <Disclosure title="Standard ZAP guidance">{finding.fix.standardGuidance}</Disclosure>}
          </TabsContent>
        </Tabs>

        <aside className="space-y-4 finding-detail-sidebar">
          <div className="space-y-3 rounded-md border p-4">
            <h2 className="text-sm font-medium">Your decision</h2>
            <Select value={decision || undefined} onValueChange={(value) => setDecision(value as Decision)}>
              <SelectTrigger><SelectValue placeholder="Choose a decision" /></SelectTrigger>
              <SelectContent>
                {(Object.keys(DECISION_LABEL) as Decision[]).map((item) => <SelectItem key={item} value={item}>
                  {DECISION_LABEL[item]}{item === finding.verdict.suggested ? " (suggested)" : ""}
                </SelectItem>)}
              </SelectContent>
            </Select>
            <Textarea value={note} onChange={(event) => setNote(event.target.value)} placeholder="What did you check? Is the finding real?" rows={4} />
            <Button className="w-full" disabled={!decision} onClick={() => save()}>Save decision</Button>
          </div>

          <dl className="space-y-1.5 rounded-md border p-4 text-xs">
            {finding.cwe && <Row label="CWE" value={finding.cwe} />}
            {finding.detectedAt && <Row label="Detected" value={finding.detectedAt} />}
            {finding.uploadedBy && <Row label="Uploaded by" value={finding.uploadedBy} />}
          </dl>
        </aside>
      </div>
    </div>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return <div className="flex justify-between gap-4"><dt className="text-muted-foreground">{label}</dt><dd className="text-right">{value}</dd></div>;
}

function Disclosure({ title, children }: { title: string; children: React.ReactNode }) {
  return <Collapsible className="rounded-md border">
    <CollapsibleTrigger className="group flex w-full items-center justify-between px-3 py-2.5 text-sm font-medium">
      {title}<ChevronDown className="size-4 text-muted-foreground transition-transform group-data-[state=open]:rotate-180" />
    </CollapsibleTrigger>
    <CollapsibleContent className="px-3 pb-3 text-sm leading-6 text-muted-foreground">{children}</CollapsibleContent>
  </Collapsible>;
}
