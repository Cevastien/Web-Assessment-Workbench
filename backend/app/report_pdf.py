"""Render a single assessment snapshot. No database or external network reads."""

from collections import Counter
from datetime import datetime, timezone
from io import BytesIO
import re
from xml.sax.saxutils import escape

from pathlib import Path
import reportlab
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import CondPageBreak, LongTable, PageBreak, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

from .assessment_metrics import SEVERITIES
from .report_branding import draw_logo


# Embed the same portable typefaces on every page and printer.
_FONT_DIR = Path(reportlab.__file__).parent / "fonts"
for _name, _file in (("Workbench", "Vera.ttf"), ("Workbench-Bold", "VeraBd.ttf"),
                     ("Workbench-Italic", "VeraIt.ttf"), ("Workbench-BoldItalic", "VeraBI.ttf")):
    if _name not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(TTFont(_name, str(_FONT_DIR / _file)))
pdfmetrics.registerFontFamily("Workbench", normal="Workbench", bold="Workbench-Bold",
                             italic="Workbench-Italic", boldItalic="Workbench-BoldItalic")

_INK = colors.HexColor("#1f2328")
_MUTED = colors.HexColor("#51596a")
_ACCENT = colors.HexColor("#b23e00")
_BORDER = colors.HexColor("#dce0e8")
_SOFT = colors.HexColor("#f4f5f9")
_RISK_COLORS = {"critical": "#a11825", "high": "#b4521c", "informational": "#356778", "medium": "#805b00", "low": "#247a33"}
_DECISIONS = {"needs_review": "To review", "confirmed": "Confirmed", "rejected": "False positive"}

_BODY = ParagraphStyle("Body", fontName="Workbench", fontSize=10, leading=14.5, textColor=_INK,
                       spaceAfter=4, splitLongWords=True, allowOrphans=False)
_TITLE = ParagraphStyle("Title", parent=_BODY, fontName="Workbench-Bold", fontSize=23, leading=28,
                        spaceAfter=12, keepWithNext=True)
_HEADING = ParagraphStyle("Heading", parent=_TITLE, fontSize=14, leading=18, spaceBefore=13, spaceAfter=7)
_SUBHEAD = ParagraphStyle("Subhead", parent=_HEADING, fontSize=11, leading=15, textColor=_ACCENT,
                          spaceBefore=8, spaceAfter=5)
_CELL = ParagraphStyle("Cell", parent=_BODY, fontSize=9, leading=12.5, spaceAfter=0, allowOrphans=True)
_LABEL = ParagraphStyle("Label", parent=_CELL, fontName="Workbench-Bold", textColor=_MUTED, fontSize=8)
_COUNT = ParagraphStyle("Count", parent=_CELL, fontName="Workbench-Bold", fontSize=18, leading=22)
_STEP = ParagraphStyle("Step", parent=_BODY, leftIndent=18, bulletIndent=2, bulletColor=_ACCENT)
_REGISTER_TITLE = ParagraphStyle("Register title", parent=_HEADING, keepWithNext=False)


def _text(value, fallback="Not recorded") -> str:
    if not isinstance(value, (str, int, float)):
        return fallback
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", str(value)).translate(str.maketrans({"\u2010":"-","\u2011":"-","\u2012":"-","\u2013":"-","\u2014":"-","\u2192":"->","\u2265":">=","\u2264":"<="})).strip() or fallback


def _safe(value) -> str:
    # Values include untrusted report text. Never interpret them as ReportLab XML.
    return escape(_text(value)).replace("\n", "<br/>")


def _timestamp(value) -> str:
    try:
        dt = datetime.fromisoformat(str(value))
    except ValueError:
        return "Not recorded"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%d %b %Y, %H:%M:%S UTC")


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _items(value):
    if isinstance(value, str) and value.strip():
        return [value]
    return value if isinstance(value, list) else []


def _severity(item):
    return _text(item.get("effective_severity"), "unknown").lower()


def _metrics(summary, width):
    decisions = _mapping(summary.get("verification_counts"))
    metrics = [("Total findings", summary.get("total", 0)), ("To review", decisions.get("needs_review", 0)),
               ("Confirmed", decisions.get("confirmed", 0)), ("False positive", decisions.get("rejected", 0)),
               ("Verified fixes", summary.get("solved", 0))]
    cells = [[Paragraph(name.upper(), _LABEL), Paragraph(_safe(count), _COUNT)] for name, count in metrics]
    return Table([cells], colWidths=[width / len(cells)] * len(cells), style=TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), _SOFT),
        ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#fae8dc")),
        ("LINEBEFORE", (1, 0), (-1, 0), 0.5, _BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
    ]), spaceAfter=9)


class _Register(LongTable):
    def split(self, availWidth, availHeight):
        parts = super().split(availWidth, availHeight)
        # With in-row splitting enabled, Platypus can try to place a second
        # copy of the column headers in the space below the final whole row.
        if len(parts) == 2:
            parts.insert(1, PageBreak())
        return parts


def _register(findings, width):
    rows = [[Paragraph(label, _LABEL) for label in ("NO.", "FINDING AND LOCATION", "RISK", "ASSESSOR DECISION")]]
    for index, item in enumerate(findings, 1):
        title = item.get("title") or item.get("vuln_name")
        location = item.get("url") or item.get("target_url")
        details = [Paragraph(f"<b>{_safe(title)}</b>", _CELL), Paragraph(_safe(location), _CELL)]
        if item.get("verification") != "confirmed" and item.get("assessor_comment"):
            details.append(Paragraph("<b>Note</b> " + _safe(item["assessor_comment"]), _CELL))
        severity = _severity(item)
        color = _RISK_COLORS.get(severity, "#51596a")
        decision = _DECISIONS.get(item.get("verification"), "Not recorded")
        review = [Paragraph(f"<b>{decision}</b>", _CELL)]
        if item.get("verified_by_surname"):
            review.append(Paragraph("Reviewed by " + _safe(item["verified_by_surname"]), _CELL))
        if item.get("verified_at"):
            review.append(Paragraph(_timestamp(item["verified_at"]), _CELL))
        if item.get("is_solved"):
            review.append(Paragraph("Verified fix", _CELL))
        elif item.get("lifecycle_status"):
            review.append(Paragraph(_safe(item["lifecycle_status"]), _CELL))
        if item.get("retest_status") in {"passed", "failed"}:
            review.append(Paragraph("Retest " + _safe(item["retest_status"]), _CELL))
        rows.append([Paragraph(str(index), _CELL), details,
                     Paragraph(f'<font color="{color}"><b>{_safe(severity.capitalize())}</b></font>', _CELL), review])
    return _Register(rows, colWidths=[32, width - 252, 100, 120], repeatRows=1, splitInRow=72, style=TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef0f4")),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5, _BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))


def _add(story, label, value):
    story.append(Paragraph(f"<b>{_safe(label)}</b> &nbsp;{_safe(value)}", _BODY))


def _steps(story, section):
    for index, action in enumerate(_items(section.get("steps")), 1):
        if _text(action, ""):
            story.append(Paragraph(_safe(action), _STEP, bulletText=f"{index}."))
    if section.get("expected_result"):
        _add(story, "Expected result", section["expected_result"])


def _confirmed_detail(story, index, item):
    story.append(Paragraph(f'{index}. {_safe(item.get("title") or item.get("vuln_name"))}', _SUBHEAD))
    _add(story, "Affected URL", item.get("url") or item.get("target_url"))
    _add(story, "Current risk", _severity(item).capitalize())
    _add(story, "Scanner severity", _text(item.get("scanner_severity")).capitalize())
    _add(story, "Description", item.get("description") or item.get("raw_description"))
    _add(story, "Evidence", item.get("evidence"))
    if item.get("remediation"):
        _add(story, "Scanner recommendation", item["remediation"])
    _add(story, "Assessor notes", item.get("assessor_comment"))
    if item.get("verified_at"):
        _add(story, "Confirmed on", _timestamp(item["verified_at"]))
    if item.get("fix_implemented_at"):
        _add(story, "Fix recorded", _timestamp(item["fix_implemented_at"]))
    if item.get("retested_at"):
        _add(story, "Retest date", _timestamp(item["retested_at"]))
    if item.get("retest_notes"):
        _add(story, "Retest notes", item["retest_notes"])

    result = _mapping(_mapping(item.get("ai_analysis")).get("result"))
    for label, key in (("AI suggested severity", "suggested_severity"), ("Evidence assessment", "evidence_assessment")):
        if result.get(key):
            _add(story, label, result[key])
    sections = _mapping(item.get("ai_review_sections"))
    for key, label, legacy in (("explain", "AI explanation", "investigation_steps"),
                               ("check", "AI verification guidance", "verification_steps"),
                               ("fix", "AI fix suggestion", "fix_steps")):
        section = _mapping(sections.get(key))
        if section:
            _add(story, label, section.get("summary"))
            _steps(story, section)
            if section.get("unverified_reason"):
                _add(story, "Still unverified", section["unverified_reason"])
            continue
        fallback = {"explain": result.get("explanation") or item.get("ai_explanation"),
                    "fix": result.get("remediation") or item.get("ai_remediation")}.get(key)
        if fallback:
            _add(story, label, fallback)
        for step in _items(result.get(legacy)):
            if isinstance(step, dict):
                _add(story, label, " / ".join(_text(step[k]) for k in ("tool", "where") if step.get(k)))
                _steps(story, step)
    if result.get("requires_active_test") and result.get("active_test_note"):
        _add(story, "Authorized active test note", result["active_test_note"])


def render_assessment_pdf(scan: dict, target: dict | None, findings: list[dict], summary: dict) -> bytes:
    """Export all recorded decisions, with evidence details only for confirmed findings."""
    buffer = BytesIO()
    target = target or {}
    generated = _timestamp(summary.get("generated_at"))
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=42, rightMargin=42,
                            topMargin=72, bottomMargin=54, title="Security Assessment Report", author="Pentest Workbench", subject="Assessment " + str(scan.get("id", "")))
    width = doc.width - 12  # The default Platypus frame has six points of padding on either side.

    def page_chrome(canvas, document):
        canvas.saveState()
        page_width, page_height = document.pagesize
        draw_logo(canvas, 48, page_height - 45, 24)
        canvas.setFont("Workbench-Bold", 9)
        canvas.setFillColor(_INK)
        canvas.drawString(80, page_height - 31, "PENTEST WORKBENCH")
        canvas.setFont("Workbench", 8)
        canvas.setFillColor(_MUTED)
        canvas.drawRightString(page_width - 48, page_height - 31, "WEB SECURITY ASSESSMENT")
        canvas.setStrokeColor(_BORDER)
        canvas.line(48, page_height - 56, page_width - 48, page_height - 56)
        canvas.line(48, 44, page_width - 48, 44)
        canvas.setFont("Workbench", 7)
        canvas.drawString(48, 30, f"Generated {generated}")
        canvas.drawString(48, 18, "CONFIDENTIAL | Assessment " + _text(scan.get("id")))
        canvas.drawRightString(page_width - 48, 30, f"Page {document.page}")
        canvas.restoreState()

    story = [Paragraph("ASSESSMENT RECORD / GENERATED SNAPSHOT", _LABEL), Spacer(1, 14),
             Paragraph("Security Assessment Report", _TITLE),
             Paragraph(_safe(target.get("name")), _HEADING),
             Paragraph(_safe(target.get("url")), _BODY), Spacer(1, 14),
             Paragraph("<b>Report reference</b> " + _safe(scan.get("id")), _BODY),
             Paragraph("<b>Assessment date</b> " + _timestamp(scan.get("created_at")), _BODY),
             Paragraph("<b>Exported at</b> " + generated, _BODY),
             Paragraph("Counts and decisions cover this assessment only, including all finding statuses. Export again after saving changes; downloaded files remain snapshots.", _BODY),
             Paragraph("<b>Prepared by</b> " + _safe(scan.get("uploaded_by_surname")), _BODY),
             Spacer(1, 14), _metrics(summary, width),
             Paragraph("Executive summary", _HEADING),
             Paragraph(f"This report records {_safe(summary.get('total', len(findings)))} scanner observations. "
                       f"{_safe(summary.get('validated_count', 0))} have been confirmed by an assessor. "
                       "Scanner severity and AI suggestions require human verification; a completed scan does not establish that the application is secure.", _BODY)]
    risks = _mapping(summary.get("severity_counts"))
    validated_risks = _mapping(summary.get("validated_severity_counts"))
    distribution = " &nbsp; &nbsp; ".join(
        f'<font color="{_RISK_COLORS.get(key, "#51596a")}">{key.capitalize()} <b>{_safe(risks.get(key, 0))}</b></font>'
        for key in SEVERITIES
        if key != "unknown" or risks.get(key))
    story.append(Paragraph("<b>Risk levels</b> &nbsp; " + distribution, _BODY))
    story.append(Paragraph(f'<b>High or critical</b> &nbsp;{_safe(summary.get("high_risk"))}'
                           f' &nbsp; &nbsp; <b>Scan AI analysis</b> &nbsp;{_safe(_text(_mapping(scan.get("ai_report")).get("status")).capitalize())}', _BODY))
    validated_distribution = " &nbsp; &nbsp; ".join(
        f'<font color="{_RISK_COLORS.get(key, "#51596a")}">{key.capitalize()} <b>{_safe(validated_risks.get(key, 0))}</b></font>'
        for key in SEVERITIES
        if key != "unknown" or validated_risks.get(key)
    ) or "None confirmed"
    story.append(Paragraph(
        f'<b>Validated vulnerabilities</b> &nbsp;{_safe(summary.get("validated_count", 0))} '
        f'&nbsp; &nbsp; <b>Validated risk score</b> &nbsp;{_safe(summary.get("validated_risk_score", 0))} '
        f'&nbsp; &nbsp; <b>High or critical</b> &nbsp;{_safe(summary.get("validated_high_risk", 0))}', _BODY))
    story.append(Paragraph("<b>Validated severity levels</b> &nbsp; " + validated_distribution, _BODY))

    story.extend([PageBreak(), Paragraph("Assessment details", _HEADING)])
    _add(story, "Target", target.get("name"))
    _add(story, "Website", target.get("url"))
    _add(story, "Application", target.get("application_description"))
    _add(story, "Authorized contact", target.get("owner_contact"))
    _add(story, "Assessment date", _timestamp(scan.get("created_at")))
    _add(story, "Assessment ID", scan.get("id"))
    _add(story, "Source", scan.get("source"))
    _add(story, "Assessment status", summary.get("assessment_status") or scan.get("status"))
    uploader = " / ".join(_text(scan[k]) for k in ("uploaded_by_surname", "uploaded_by_email") if scan.get(k))
    _add(story, "Uploaded by", uploader)
    if scan.get("pentest_completed_at"):
        _add(story, "Completed on", _timestamp(scan["pentest_completed_at"]))
        _add(story, "Completed by", scan.get("pentest_completed_by_surname") or scan.get("pentest_completed_by_email"))

    story.append(Paragraph("Assessment scope", _HEADING))
    for label, key in (("In scope", "in_scope"), ("Out of scope", "out_of_scope")):
        _add(story, label, "\n".join(_text(url) for url in _items(target.get(key))) or "None recorded")
    _add(story, "Methodology", scan.get("method"))
    groups = Counter((_text(item.get("title") or item.get("vuln_name")), _severity(item)) for item in findings)
    if groups:
        story.extend([CondPageBreak(160), Paragraph("Finding types in this assessment", _HEADING)])
        group_rows = [[Paragraph(value, _LABEL) for value in ("FINDING TYPE", "SEVERITY", "COUNT")]]
        for (title, severity), count in groups.items():
            group_rows.append([Paragraph(_safe(title), _CELL), Paragraph(_safe(severity.capitalize()), _CELL), Paragraph(str(count), _CELL)])
        story.append(LongTable(group_rows, colWidths=[width - 145, 100, 45], repeatRows=1, style=TableStyle([
            ("BACKGROUND", (0,0), (-1,0), _SOFT), ("VALIGN",(0,0),(-1,-1),"TOP"),
            ("LINEBELOW",(0,0),(-1,-1),.5,_BORDER), ("TOPPADDING",(0,0),(-1,-1),7),
            ("BOTTOMPADDING",(0,0),(-1,-1),7)])))
    ai = scan.get("ai_report") or {}
    if ai.get("status") == "complete":
        story.append(Paragraph("Consolidated AI analysis", _HEADING))
        story.append(Paragraph(_safe(ai.get("summary")), _BODY))
        for priority in ai.get("priorities", []):
            _add(story, priority.get("title", "Priority"), str(priority.get("reason", "")) + "\n" + str(priority.get("recommended_action", "")))
        for advice in ai.get("guidance", []):
            story.extend([CondPageBreak(160), Paragraph(_safe(advice.get("title", "Finding guidance")), _SUBHEAD)])
            _add(story, "In plain English", advice.get("plain_english"))
            _add(story, "Technical explanation", advice.get("technical_details"))
            for label, key in (("How to check", "how_to_check"), ("Verify the fix", "verify_fix")):
                _add(story, label, "\n".join(str(step.get("action", "")) + " Expected: " + str(step.get("expected_result", "")) for step in advice.get(key, [])))
            _add(story, "How to fix", "\n".join(advice.get("how_to_fix", [])))
            for example in advice.get("code_examples", []):
                _add(story, "AI example / " + str(example.get("label", "Code")), "Suggested template; verify before use. " + str(example.get("where_to_use", "")))
                story.append(Preformatted(str(example.get("code", "")), ParagraphStyle("Code", fontName="Courier", fontSize=8, leading=11, spaceAfter=6), maxLineLength=95))
                _add(story, "Expected result", example.get("expected_result"))
            _add(story, "Possible false positive", advice.get("false_positive_notes"))
            _add(story, "Evidence to record", "\n".join(advice.get("evidence_to_record", [])))
        _add(story, "Next steps", "\n".join(ai.get("next_steps", [])))
        _add(story, "AI limitations", "\n".join(ai.get("limitations", [])))
    confirmed = [(i, item) for i, item in enumerate(findings, 1) if item.get("verification") == "confirmed"]
    if confirmed:
        story.extend([CondPageBreak(165), Paragraph("Confirmed findings", _HEADING)])
        for index, item in confirmed:
            _confirmed_detail(story, index, item)
    elif findings:
        story.append(Paragraph("No findings have been confirmed by an assessor.", _BODY))
    story.extend([Paragraph("Limitations", _HEADING), Paragraph(_safe(scan.get("limitations")), _BODY)])
    story.extend([PageBreak(), Paragraph("Appendix / observations register", _HEADING),
                  Paragraph("Every observation belongs to this assessment only. Pending observations are not confirmed vulnerabilities.", _BODY)])
    if findings:
        story.append(_register(findings, width))
    else:
        story.append(Paragraph("No findings were recorded for this assessment.", _BODY))
    story.extend([PageBreak(), Paragraph("Review & sign-off", _TITLE)])
    _add(story, "Application", target.get("name"))
    _add(story, "Assessment reference", scan.get("id"))
    story.append(Paragraph("Complete the fields below after reviewing the scope, evidence, limitations and recorded decisions. This report is unsigned until signed manually.", _BODY))
    story.append(Spacer(1, 20))
    signature_cells = []
    for role, name in (("PREPARED BY / ASSESSOR", scan.get("uploaded_by_surname") or "________________________"),
                       ("REVIEWED BY / AUTHORIZED REVIEWER", "________________________")):
        signature_cells.append([Paragraph(role, _LABEL), Spacer(1, 12),
            Paragraph("Name: " + _safe(name), _BODY), Spacer(1, 12),
            Paragraph("Organization: ____________________", _CELL), Spacer(1, 28),
            Paragraph("Signature: _______________________", _CELL), Spacer(1, 16),
            Paragraph("Date: ___________________________", _CELL)])
    story.append(Table([signature_cells], colWidths=[width / 2] * 2, style=TableStyle([
        ("VALIGN", (0,0), (-1,-1), "TOP"), ("BOX", (0,0),(-1,-1),.6,_BORDER),
        ("INNERGRID", (0,0),(-1,-1),.6,_BORDER), ("TOPPADDING",(0,0),(-1,-1),16),
        ("BOTTOMPADDING",(0,0),(-1,-1),20), ("LEFTPADDING",(0,0),(-1,-1),14)])))
    story.append(Spacer(1, 20))
    story.append(Paragraph("Sign-off records the named reviewers' acknowledgement of this assessment snapshot. It does not replace remediation verification or authorize additional testing.", _BODY))
    doc.build(story, onFirstPage=page_chrome, onLaterPages=page_chrome)
    return buffer.getvalue()
