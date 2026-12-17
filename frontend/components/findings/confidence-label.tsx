import { Sparkles } from "lucide-react";
import { findingAiConfidence, aiConfidenceExplanation } from "@/lib/finding-confidence";
import type { AiConfidenceReport } from "@/lib/scan-results";
export function ConfidenceLabel({finding,scan}:{finding:{id:string};scan?:{ai_confidence?:AiConfidenceReport|null}}) {
  const estimate=findingAiConfidence(finding,scan);
  const pending=!scan?.ai_confidence||["pending","running"].includes(scan.ai_confidence.status);
  return <span className="finding-confidence" title={estimate?`${estimate.reason} ${aiConfidenceExplanation} Source: ${estimate.provider??"AI"} / ${estimate.model??"model not recorded"}. Shared by ${estimate.shared_observations??1} observations.`:scan?.ai_confidence?.detail||"AI estimate is being prepared automatically."} aria-label={`AI confidence estimate: ${estimate?`${estimate.percent}%`:pending?"Pending":"Unavailable"}`}><Sparkles size={12} strokeWidth={1.75} aria-hidden="true"/>AI confidence: {estimate?`${estimate.percent}%`:pending?"Pending":"Unavailable"}</span>;
}
