import { Sparkles } from "lucide-react";
import type { ScanAiReport } from "@/lib/scan-results";

export function AiSource({report}:{report?:ScanAiReport|null}) {
  const ready=report?.status==="complete";
  return <span className="ai-source-label"><Sparkles size={14} strokeWidth={1.75} aria-hidden="true"/>{ready?"AI-generated guidance":"AI guidance"}{report?.provider&&<span> · {report.provider}</span>}{ready&&report?.model&&<span title={report.model}> · {report.model}</span>}{!ready&&<span> · {report?.status==="failed"||report?.status==="unavailable"?"Unavailable":"Preparing"}</span>}</span>;
}
