import type { AiConfidenceReport } from "./scan-results.ts";
type ConfidenceFinding = { scanner_observation?: Record<string,unknown> | null };
const labels = ["False positive", "Low", "Medium", "High", "Scanner-confirmed"] as const;
/** ZAP confidence codes are categories, not calibrated probabilities. */
export function scannerConfidence(finding:ConfidenceFinding):string {
  const raw=finding.scanner_observation?.confidence;
  if(raw===undefined||raw===null||typeof raw!=="string"&&typeof raw!=="number")return "Not reported";
  const value=String(raw).trim().toLowerCase();
  if(/^[0-4]$/.test(value))return labels[Number(value)];
  const names:Record<string,string>={low:"Low",medium:"Medium",high:"High",confirmed:"Scanner-confirmed","user confirmed":"Scanner-confirmed","false positive":"False positive"};
  return names[value]??"Not reported";
}
export const confidenceExplanation="Confidence reported by the scanner, separate from severity and your assessor decision. This level is not a probability or a verification of a fix.";

export function findingAiConfidence(finding:{id:string},scan?:{ai_confidence?:AiConfidenceReport|null}) {
  const report=scan?.ai_confidence;
  const entry=report?.estimates?.[finding.id];
  if(!entry||!Number.isInteger(entry.percent)||entry.percent<0||entry.percent>100||!entry.reason?.trim())return undefined;
  return {...entry,provider:report?.provider,model:report?.model,generated_at:report?.generated_at};
}
export const aiConfidenceExplanation="Subjective AI estimate of support in the supplied evidence, not a calibrated probability or human confirmation. Identical evidence profiles may share an estimate.";
