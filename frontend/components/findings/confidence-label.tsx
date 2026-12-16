import { scannerConfidence, confidenceExplanation } from "@/lib/finding-confidence";
export function ConfidenceLabel({finding}:{finding:{scanner_observation?:Record<string,unknown>|null}}) {
  const label=scannerConfidence(finding);
  return <span className="finding-confidence" title={confidenceExplanation} aria-label={`Scanner confidence: ${label}`}>{label}</span>;
}
