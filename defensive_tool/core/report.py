"""Generazione del report del caso (HTML autonomo + JSON riassuntivo)."""

from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .case import Case, utc_now
from .evidence import verify_citations
from .findings import SEVERITIES, severity_rank

SEVERITY_COLORS = {
    "critical": "#7a1020",
    "high": "#c0392b",
    "medium": "#d68910",
    "low": "#2e86c1",
    "info": "#6c757d",
}


def collect_findings(case: Case) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    artifacts = case.load_artifacts()
    findings: List[Dict[str, Any]] = []
    for art in artifacts:
        for f in art.get("findings", []):
            findings.append({**f, "artifact_time": art.get("generated_utc")})
    findings.sort(key=lambda f: severity_rank(f.get("severity", "info")), reverse=True)
    return findings, artifacts


def _esc(value: Any) -> str:
    if isinstance(value, (dict, list)):
        value = json.dumps(value, indent=1, default=str, ensure_ascii=False)
    return html.escape(str(value))


def build_report(case: Case) -> Dict[str, Path]:
    findings, artifacts = collect_findings(case)
    counts = Counter(f.get("severity", "info") for f in findings)
    generated = utc_now()

    cites = verify_citations(case)
    summary = {
        "case": case.meta,
        "generated_utc": generated,
        "artifacts": len(artifacts),
        "findings_by_severity": {s: counts.get(s, 0) for s in reversed(SEVERITIES)},
        "findings": findings,
        "custody_problems": case.verify_custody(),
        "citations": {"checked": cites["checked"], "verified": cites["verified"],
                      "unverifiable": len(cites["unverifiable"]), "mismatched": cites["mismatched"]},
    }
    json_path = case.reports / "report.json"
    json_path.write_text(json.dumps(summary, indent=2, default=str, ensure_ascii=False), encoding="utf-8")

    badges = "".join(
        f'<span class="badge" style="background:{SEVERITY_COLORS[s]}">{s.upper()}: {counts.get(s, 0)}</span>'
        for s in reversed(SEVERITIES)
    )
    rows = []
    for f in findings:
        sev = f.get("severity", "info")
        evidence = f.get("evidence") or {}
        rows.append(
            "<tr>"
            f'<td><span class="badge" style="background:{SEVERITY_COLORS.get(sev, "#999")}">{_esc(sev)}</span></td>'
            f"<td>{_esc(f.get('module', ''))}</td>"
            f"<td><strong>{_esc(f.get('title', ''))}</strong><div class='detail'>{_esc(f.get('detail', ''))}</div>"
            + (f"<details><summary>Evidenze</summary><pre>{_esc(evidence)}</pre></details>" if evidence else "")
            + "</td></tr>"
        )
    modules = Counter(a.get("module", "?") for a in artifacts)
    module_list = "".join(f"<li>{_esc(m)}: {n} esecuzioni</li>" for m, n in sorted(modules.items()))
    problems = summary["custody_problems"]
    custody_html = (
        "<p class='ok'>Tutti gli hash registrati corrispondono.</p>"
        if not problems
        else "<ul class='bad'>" + "".join(f"<li>{_esc(p)}</li>" for p in problems) + "</ul>"
    )
    c = summary["citations"]
    cite_html = (f"<p class='{'bad' if c['mismatched'] else 'ok'}'>{c['verified']} citazioni su {c['checked']} "
                 f"ritrovate nei file sorgente"
                 + (f"; {c['unverifiable']} non verificabili perche' il file sorgente non e' disponibile" if c["unverifiable"] else "")
                 + ".</p>"
                 + ("<ul class='bad'>" + "".join(f"<li>{_esc(m['text'][:120])} ({_esc(m['file'])})</li>"
                                                for m in c["mismatched"]) + "</ul>" if c["mismatched"] else ""))
    meta_rows = "".join(f"<tr><th>{_esc(k)}</th><td>{_esc(v)}</td></tr>" for k, v in case.meta.items())

    page = f"""<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8">
<title>Report caso {_esc(case.meta.get('name'))}</title>
<style>
body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 2rem auto; max-width: 1100px; color: #1d1d1f; padding: 0 1rem; }}
h1 {{ margin-bottom: .2rem; }}
.sub {{ color: #666; margin-top: 0; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
th, td {{ border-bottom: 1px solid #e3e3e3; padding: .5rem; text-align: left; vertical-align: top; overflow-wrap: anywhere; }}
.badge {{ color: #fff; border-radius: 4px; padding: 2px 8px; font-size: .8rem; margin-right: 6px; white-space: nowrap; }}
.detail {{ color: #444; font-size: .9rem; margin-top: .2rem; }}
pre {{ background: #f6f8fa; padding: .6rem; overflow-x: auto; font-size: .8rem; }}
.ok {{ color: #1e7e34; }} .bad {{ color: #c0392b; }}
</style></head><body>
<h1>Report del caso: {_esc(case.meta.get('name'))}</h1>
<p class="sub">Generato il {_esc(generated)} UTC &middot; {len(findings)} rilevamenti da {len(artifacts)} artefatti</p>
<p>{badges}</p>
<h2>Metadati</h2><table>{meta_rows}</table>
<h2>Moduli eseguiti</h2><ul>{module_list or '<li>nessuno</li>'}</ul>
<h2>Integrita' della catena di custodia</h2>{custody_html}
<h2>Citazioni delle prove</h2>{cite_html}
<h2>Rilevamenti</h2>
<table><thead><tr><th>Severita'</th><th>Modulo</th><th>Descrizione</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan=3>Nessun rilevamento.</td></tr>'}</tbody></table>
<p class="sub">I rilevamenti sono indicatori da verificare, non conclusioni: ogni voce va confermata dall'analista.</p>
</body></html>"""
    html_path = case.reports / "report.html"
    html_path.write_text(page, encoding="utf-8")
    case.register_file(json_path, action="report_generated")
    case.register_file(html_path, action="report_generated")
    case.refresh_index()
    return {"html": html_path, "json": json_path}
