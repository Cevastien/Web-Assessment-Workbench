"""Self-contained, print-ready assessment HTML from the same snapshot as PDF."""
from collections import Counter
from datetime import datetime, timezone
from html import escape
from .report_branding import LOGO_SVG


def render_assessment_html(scan, target, findings, summary):
    target = target or {}
    def text(value, fallback="Not recorded"):
        return escape(str(value if value is not None and value != "" else fallback))
    def paragraph(label, value):
        return '<p><b>' + text(label) + ':</b> ' + text(value).replace('\n', '<br>') + '</p>'
    def listing(values):
        return '<ul>' + ''.join('<li>' + text(value) + '</li>' for value in (values or [])) + '</ul>'
    def section(title, content, extra=""):
        return '<section class="' + extra + '"><h2>' + text(title) + '</h2>' + content + '</section>'
    def date(value):
        try:
            parsed = datetime.fromisoformat(str(value))
            if parsed.tzinfo is None: parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).strftime('%d %b %Y, %H:%M UTC')
        except (ValueError, TypeError): return 'Not recorded'
    generated = date(summary.get('generated_at'))
    decisions = summary.get('verification_counts') or {}
    risk_counts = summary.get('severity_counts') or {}
    severity_names = ['critical','high','medium','low','informational','unknown']
    metrics = '<div class="metrics">' + ''.join('<div><span>' + name + '</span><strong>' + text(count) + '</strong></div>' for name,count in [
        ('Observations',len(findings)), ('Confirmed',decisions.get('confirmed',0)),
        ('To review',decisions.get('needs_review',0)),('False positives',decisions.get('rejected',0)),('Verified fixes',summary.get('solved',0))]) + '</div>'
    risk_table = '<table><thead><tr>' + ''.join('<th>' + key.title() + '</th>' for key in severity_names) + '</tr></thead><tbody><tr>' + ''.join('<td class="risk ' + key + '">' + text(risk_counts.get(key,0)) + '</td>' for key in severity_names) + '</tr></tbody></table>'
    prepared = scan.get('uploaded_by_surname') or 'Not recorded'
    cover = '<header class="brand">' + LOGO_SVG + '<div><b>PENTEST WORKBENCH</b><span>WEB SECURITY ASSESSMENT</span></div><small>CONFIDENTIAL</small></header>'
    cover += '<section class="cover"><div class="eyebrow">ASSESSMENT RECORD / GENERATED SNAPSHOT</div><h1>Security Assessment Report</h1><h2>' + text(target.get('name')) + '</h2><p class="url">' + text(target.get('url')) + '</p>'
    cover += paragraph('Assessment reference',scan.get('id')) + paragraph('Assessment date',date(scan.get('created_at'))) + paragraph('Prepared by',prepared) + paragraph('Generated',generated) + paragraph('Scan AI analysis',(scan.get('ai_report') or {}).get('status'))
    cover += '<p class="note">Counts and decisions cover this assessment only, including all finding statuses. Export again after saving changes; downloaded files remain snapshots.</p>'
    cover += metrics + '<h2>Executive summary</h2><p>This snapshot records ' + str(len(findings)) + ' scanner observations and ' + str(decisions.get('confirmed',0)) + ' assessor-confirmed findings. A completed scan is not a certification that the website is secure.</p><h3>Severity summary</h3>' + risk_table + '<p class="note">Severity includes scanner observations and assessor adjustments. AI suggestions are advisory and require human verification.</p></section>'
    content = section('Assessment scope',paragraph('Website',target.get('url')) + paragraph('Application',target.get('application_description')) + paragraph('Authorized contact',target.get('owner_contact')) + '<h3>In scope</h3>' + listing(target.get('in_scope')) + '<h3>Out of scope</h3>' + listing(target.get('out_of_scope')) + paragraph('Method and tools',scan.get('method')) + paragraph('Execution status',scan.get('status')), 'page-start')
    groups = Counter((str(item.get('title') or 'Unnamed observation'),str(item.get('effective_severity') or 'unknown')) for item in findings)
    group_rows = ''.join('<tr><td>' + text(title) + '</td><td class="risk ' + (risk if risk in severity_names else 'unknown') + '">' + text(risk.title()) + '</td><td>' + str(count) + '</td></tr>' for (title,risk),count in groups.items())
    content += section('Finding types in this assessment','<table><thead><tr><th>Finding type</th><th>Severity</th><th>Observations</th></tr></thead><tbody>' + group_rows + '</tbody></table>' if groups else '<p>No findings recorded.</p>')
    ai = scan.get('ai_report') or {}
    if ai.get('status') == 'complete':
        guidance = paragraph('Summary',ai.get('summary'))
        for priority in ai.get('priorities',[]):
            guidance += '<h3>' + text(priority.get('title')) + '</h3>' + paragraph('Priority',priority.get('reason')) + paragraph('Recommended action',priority.get('recommended_action'))
        for advice in ai.get('guidance',[]):
            guidance += '<article><h3>' + text(advice.get('title')) + '</h3>' + paragraph('In plain English',advice.get('plain_english')) + paragraph('Technical explanation',advice.get('technical_details'))
            for title,key in [('How to check','how_to_check'),('Verify the fix','verify_fix')]:
                guidance += '<h4>' + title + '</h4><ol>' + ''.join('<li>' + text(step.get('action')) + '<p class="note">Expected: ' + text(step.get('expected_result')) + '</p></li>' for step in advice.get(key,[]) if isinstance(step,dict)) + '</ol>'
            for example in advice.get('code_examples', []):
                guidance += '<h4>AI example / ' + text(example.get('label')) + '</h4><p class="note">Suggested template; verify before use.</p>' + paragraph('Where to use',example.get('where_to_use')) + '<pre><code>' + text(example.get('code')) + '</code></pre>' + paragraph('Expected result',example.get('expected_result'))
            guidance += '<h4>How to fix</h4>' + listing(advice.get('how_to_fix')) + paragraph('Possible false positive',advice.get('false_positive_notes')) + '<h4>Evidence to record</h4>' + listing(advice.get('evidence_to_record')) + '</article>'
        guidance += '<h3>Next steps</h3>' + listing(ai.get('next_steps')) + '<h3>AI limitations</h3>' + listing(ai.get('limitations'))
        content += section('Consolidated AI analysis',guidance)
    confirmed = [item for item in findings if item.get('verification') == 'confirmed']
    verified = ''
    for item in confirmed:
        verified += '<article><h3>' + text(item.get('title')) + '</h3>' + paragraph('Affected URL',item.get('url')) + paragraph('Description',item.get('description')) + paragraph('Evidence',item.get('evidence')) + paragraph('Assessor verification notes',item.get('assessor_comment')) + paragraph('Retest status',item.get('retest_status')) + paragraph('Retest notes',item.get('retest_notes')) + '</article>'
    content += section('Confirmed vulnerabilities',verified or '<p>No findings have been confirmed by an assessor.</p>')
    content += section('Limitations',paragraph('Scope and interpretation',scan.get('limitations')))
    decisions_labels = {'confirmed':'Confirmed','needs_review':'To review','rejected':'False positive'}
    rows = ''.join('<tr><td>' + str(index) + '</td><td><b>' + text(item.get('title')) + '</b><br><span class="url">' + text(item.get('url')) + '</span></td><td>' + text(str(item.get('effective_severity','unknown')).title()) + '</td><td>' + text(decisions_labels.get(item.get('verification'),'Not recorded')) + '<br>' + text(item.get('assessor_comment'),'') + '</td></tr>' for index,item in enumerate(findings,1))
    content += section('Appendix / observations register','<p>All recorded findings in this scan. Each row belongs only to assessment ' + text(scan.get('id')) + '.</p><table><thead><tr><th>No.</th><th>Finding and location</th><th>Severity</th><th>Assessor decision</th></tr></thead><tbody>' + rows + '</tbody></table>','page-start')
    signatures = paragraph('Application',target.get('name')) + paragraph('Assessment reference',scan.get('id')) + '<p>Complete these fields after reviewing the evidence, scope, limitations and recorded decisions. This report is unsigned until signed manually.</p><div class="signatures">'
    for role,name in [('Prepared by / assessor',prepared),('Reviewed by / authorized reviewer','________________________')]:
        signatures += '<div><h3>' + role + '</h3>' + paragraph('Name',name) + '<p>Organization: ________________________</p><p class="signature-line">Signature: ___________________________</p><p>Date: _______________________________</p></div>'
    content += section('Review & sign-off',signatures + '</div><p class="note">Sign-off acknowledges this assessment snapshot. It does not replace remediation verification or authorize additional testing.</p>','page-start')
    css = '''pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f5f9;border:1px solid #dce0e8;padding:12px;font-size:9pt;line-height:1.5}code{font-family:monospace}@page{size:A4;margin:18mm 16mm 22mm}*{box-sizing:border-box}body{margin:0;background:#ececec;color:#161616;font:10pt/1.55 Arial,sans-serif}main{max-width:920px;background:#fff;margin:28px auto;padding:42px 48px}.brand{display:flex;align-items:center;gap:12px;border-bottom:1px solid #d8d3ca;padding-bottom:18px;margin-bottom:32px}.brand svg{width:36px;height:36px;flex-shrink:0}.brand b{font-size:11pt}.brand span{display:block;font-size:7pt;letter-spacing:.12em;color:#625e57}.brand small{margin-left:auto;font-size:8pt;color:#625e57}.eyebrow{font-size:8pt;color:#625e57;letter-spacing:.12em}h1{font-size:29pt;line-height:1.15;margin:18px 0 24px}h2{font-size:16pt;margin:26px 0 12px}h3{font-size:11pt;margin:20px 0 8px}h4{font-size:10pt;margin:14px 0 5px}p{margin:8px 0}.url,td{overflow-wrap:anywhere;word-break:break-word}.note{font-size:9pt;color:#515151}.metrics{display:grid;grid-template-columns:repeat(5,1fr);gap:1px;background:#d8d3ca;border:1px solid #d8d3ca;margin:28px 0}.metrics div{background:#f7f5f0;padding:14px}.metrics span{display:block;font-size:8pt;color:#625e57}.metrics strong{display:block;font-size:23pt;margin-top:8px}table{width:100%;border-collapse:collapse;font-size:9pt;margin:14px 0}thead{display:table-header-group}th{text-align:left;background:#f3f1ec;font-size:8pt}td,th{padding:9px 8px;border-bottom:1px solid #ddd;vertical-align:top}tr{break-inside:avoid}.risk{font-weight:bold}.critical{color:#a11825}.high{color:#b4521c}.medium{color:#805b00}.low{color:#247a33}.informational{color:#356778}section{margin-bottom:28px}article{border-top:1px solid #ddd;padding-top:8px}h2,h3,h4{break-after:avoid}li{margin-bottom:6px}.signatures{display:grid;grid-template-columns:1fr 1fr;gap:24px;margin:28px 0}.signatures>div{padding:18px;border:1px solid #d8d3ca;break-inside:avoid}.signature-line{padding-top:35px}footer{font-size:8pt;color:#625e57;border-top:1px solid #ddd;padding-top:10px}.toolbar{max-width:920px;margin:20px auto;font:14px Arial}.toolbar button{padding:10px 18px;border:0;border-radius:30px;background:#cf4700;color:#fff;cursor:pointer}.toolbar span{margin-left:12px;color:#555}@media print{body{background:#fff}main{margin:0;padding:0;max-width:none}.toolbar{display:none}.page-start{break-before:page}.cover{min-height:225mm}footer{position:fixed;bottom:-14mm;left:0;right:0;font-size:7pt}.signatures{gap:16px}a{color:inherit;text-decoration:none}}'''
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Security Assessment Report - ' + text(scan.get('id')) + '</title><style>' + css + '</style></head><body><div class="toolbar"><button type="button" onclick="window.print()">Print / Save as PDF</button><span>A4 · signature-ready · generated snapshot</span></div><main>' + cover + content + '<footer>PENTEST WORKBENCH | CONFIDENTIAL | Assessment ' + text(scan.get('id')) + ' | Generated ' + text(generated) + '</footer></main></body></html>'
