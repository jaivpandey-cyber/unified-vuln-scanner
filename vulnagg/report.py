"""Report writers: JSON, CSV and a self-contained HTML report."""
import csv
import html
import json
from collections import Counter
from datetime import datetime
from .models import SEVERITY_ORDER

COLORS = {"Critical": "#7b1fa2", "High": "#d32f2f", "Medium": "#f57c00", "Low": "#fbc02d", "Info": "#1976d2"}


def summary(findings):
    c = Counter(f.severity for f in findings)
    return {s: c.get(s, 0) for s in SEVERITY_ORDER}


def write_json(findings, path, meta):
    rows = [dict(tool_list=sorted(f.tools), severity=f.severity, title=f.title, url=f.url,
                 cwe=f.cwe, description=f.description, solution=f.solution,
                 evidence=f.evidence, reference=f.reference, instances=f.instances) for f in findings]
    json.dump({"meta": meta, "summary": summary(findings), "findings": rows}, open(path, "w"), indent=2)


def write_csv(findings, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Severity", "Title", "URL/Location", "CWE", "Detected by", "Instances", "Solution"])
        for f in findings:
            w.writerow([f.severity, f.title, f.url, f.cwe, "+".join(sorted(f.tools)), f.instances, f.solution])


def write_html(findings, path, meta):
    s = summary(findings)
    total = max(len(findings), 1)
    e = html.escape
    bars = "".join(
        f'<div style="flex:{max(s[k], 0.0001)};background:{COLORS[k]}" title="{k}: {s[k]}"></div>' for k in SEVERITY_ORDER)
    cards = "".join(
        f'<div class="card" style="border-top:4px solid {COLORS[k]}"><b>{s[k]}</b><span>{k}</span></div>' for k in SEVERITY_ORDER)
    rows = []
    for i, f in enumerate(findings, 1):
        tools = " ".join(f'<span class="tag">{e(t)}</span>' for t in sorted(f.tools))
        corro = ' <span class="corr" title="Reported by multiple tools">&#10003; corroborated</span>' if len(f.tools) > 1 else ""
        rows.append(f"""<tr data-sev="{f.severity}">
<td>{i}</td><td><span class="sev" style="background:{COLORS[f.severity]}">{f.severity}</span></td>
<td><b>{e(f.title)}</b>{corro}<details><summary>Details</summary>
<p><b>Description:</b> {e(f.description) or '-'}</p><p><b>Evidence:</b> {e(f.evidence) or '-'}</p>
<p><b>Solution:</b> {e(f.solution) or '-'}</p><p><b>Reference:</b> {e(f.reference) or '-'}</p></details></td>
<td class="url">{e(f.url)}</td><td>{e(f.cwe) or '-'}</td><td>{tools}</td></tr>""")
    filters = "".join(f'<button onclick="flt(\'{k}\')">{k}</button>' for k in SEVERITY_ORDER)
    doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Unified Vulnerability Report</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6f8;color:#222}}
header{{background:#1b2a41;color:#fff;padding:24px 32px}} main{{padding:24px 32px}}
.cards{{display:flex;gap:12px;margin-bottom:16px}} .card{{background:#fff;padding:14px 22px;border-radius:6px;display:flex;flex-direction:column;align-items:center;box-shadow:0 1px 3px #0002}}
.card b{{font-size:28px}} .bar{{display:flex;height:14px;border-radius:7px;overflow:hidden;margin-bottom:20px}}
table{{width:100%;border-collapse:collapse;background:#fff;box-shadow:0 1px 3px #0002}} th,td{{padding:10px;border-bottom:1px solid #e5e8eb;text-align:left;vertical-align:top;font-size:14px}}
th{{background:#eceff3}} .sev{{color:#fff;padding:2px 8px;border-radius:10px;font-size:12px}} .tag{{background:#e3eaf3;padding:2px 7px;border-radius:4px;font-size:12px;margin-right:3px}}
.corr{{color:#2e7d32;font-size:12px}} .url{{word-break:break-all;font-family:monospace;font-size:12px}} button{{margin:0 6px 12px 0;padding:6px 12px;cursor:pointer}}
details{{margin-top:6px;font-size:13px;color:#444}} footer{{padding:16px 32px;color:#777;font-size:12px}}
</style></head><body>
<header><h1>Unified Vulnerability Report</h1>
<div>Target: <b>{e(meta.get('target', 'n/a'))}</b> &nbsp;|&nbsp; Generated: {datetime.now():%Y-%m-%d %H:%M} &nbsp;|&nbsp; Sources: {e(', '.join(meta.get('sources', [])))}</div></header>
<main><div class="cards">{cards}</div><div class="bar">{bars}</div>
<p><b>{len(findings)}</b> unique findings after de-duplication (from {meta.get('raw_count', '?')} raw results).</p>
<div>{filters}<button onclick="flt('')">All</button></div>
<table id="t"><tr><th>#</th><th>Severity</th><th>Finding</th><th>Location</th><th>CWE</th><th>Detected by</th></tr>{''.join(rows)}</table></main>
<footer>For authorized security testing only. Severity for Nikto is heuristic; verify all findings manually before reporting.</footer>
<script>function flt(s){{document.querySelectorAll('#t tr[data-sev]').forEach(r=>r.style.display=(!s||r.dataset.sev===s)?'':'none')}}</script>
</body></html>"""
    open(path, "w", encoding="utf-8").write(doc)
