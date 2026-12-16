"""Current assessment values used by the workspace and report exports."""
from .models import Finding, Scan


SEVERITIES = ("critical", "high", "medium", "low", "informational", "unknown")
DECISIONS = ("needs_review", "confirmed", "rejected")
RISK_WEIGHTS = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0, "unknown": 0}


def effective_severity(item: Finding) -> str:
    # A model suggestion is advisory. Preserve the original scan for comparison.
    for value in (item.severity_override, item.assessor_severity, item.scanner_severity, item.risk_level):
        level = str(value or "").strip().lower()
        level = {"info": "informational", "critical-high": "critical"}.get(level, level)
        if level in SEVERITIES and level != "unknown":
            return level
    return "unknown"


def decision_for(item: Finding) -> str:
    return item.verification if item.verification in DECISIONS else "needs_review"


def is_solved(item: Finding) -> bool:
    return decision_for(item) == "confirmed" and item.retest_status == "passed"


def ai_reviewed(item: Finding) -> bool:
    result = item.ai_analysis.get("result") if isinstance(item.ai_analysis, dict) else None
    sections = item.ai_review_sections if isinstance(item.ai_review_sections, dict) else {}
    return bool(isinstance(result, dict) and result) or any(
        isinstance(section, dict) and str(section.get("summary") or "").strip()
        for section in sections.values()
    )


def risk_score(findings: list[Finding], *, confirmed_only: bool = False) -> int:
    """Return a transparent score from the current assessor state.

    Rejected and pending findings are deliberately excluded when callers ask
    for the validated score. The unfiltered score remains useful for showing
    the full scanner observation set.
    """
    return sum(
        RISK_WEIGHTS[effective_severity(item)]
        for item in findings
        if not confirmed_only or decision_for(item) == "confirmed"
    )


def assessment_summary(scan: Scan, findings: list[Finding]) -> dict:
    risks = dict.fromkeys(SEVERITIES, 0)
    validated_risks = dict.fromkeys(SEVERITIES, 0)
    decisions = dict.fromkeys(DECISIONS, 0)
    solved = analyzed = 0
    for item in findings:
        risks[effective_severity(item)] += 1
        if decision_for(item) == "confirmed":
            validated_risks[effective_severity(item)] += 1
        decisions[decision_for(item)] += 1
        solved += is_solved(item)
        analyzed += ai_reviewed(item)
    status = {"running": "Processing", "failed": "Failed", "cancelled": "Failed"}.get(
        scan.status, "Needs Review" if decisions["needs_review"] else "Completed"
    )
    return {
        "total": len(findings), "severity_counts": risks, "verification_counts": decisions,
        "validated_count": decisions["confirmed"], "validated_severity_counts": validated_risks,
        "solved": solved, "ai_reviewed": analyzed, "high_risk": risks["critical"] + risks["high"],
        "validated_high_risk": validated_risks["critical"] + validated_risks["high"],
        "risk_score": risk_score(findings), "validated_risk_score": risk_score(findings, confirmed_only=True),
        "assessment_status": status,
    }


def report_method(scan: Scan) -> tuple[str, str]:
    config = scan.configuration if isinstance(scan.configuration, dict) else {}
    mode = config.get("mode")
    if mode in ("recon_passive", "bounded_spider_and_passive_checks"):
        method = "OWASP ZAP recorded passive observations within the registered scope."
    elif mode == "recon_passive_active":
        method = "OWASP ZAP ran passive and active checks within the registered scope."
    elif config.get("source") == "uploaded_zap_json" or "import" in (scan.source or "").lower():
        method = "Imported scanner report. The workbench did not initiate the original scan."
    else:
        method = scan.source or "No assessment method was recorded."
    limitation = ("Counts include all recorded observations. Only assessor decisions confirm findings. "
                  "AI guidance is advisory. A solved finding requires a passed retest.")
    if scan.status in ("running", "failed", "cancelled"):
        limitation += " This assessment is incomplete and its results may change."
    return method, limitation
