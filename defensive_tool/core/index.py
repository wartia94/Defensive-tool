"""File generati del caso: AGENTS.md (entry file) e _index.md (indici di artifacts/ e external/).

Idea ripresa dal metodo ICM: una cartella deve poter essere aperta "a freddo" da una persona
o da un agente senza memoria, e dire dove si trova cosa e a che punto e'. Lo stato si legge dal
disco, non da note scritte a mano; per questo i file si riscrivono a ogni esecuzione.
"""

from __future__ import annotations

import urllib.parse
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from .findings import SEVERITIES, severity_rank

if TYPE_CHECKING:  # pragma: no cover
    from .case import Case

GENERATED = "<!-- generato da dtool: non modificare a mano, viene riscritto a ogni esecuzione -->"
MAX_TOP = 10


def _link(rel: str) -> str:
    return urllib.parse.quote(rel.replace("\\", "/"))


def _counts_text(counts: Counter) -> str:
    parts = [f"{s} {counts[s]}" for s in reversed(SEVERITIES) if counts.get(s)]
    return ", ".join(parts) or "nessuno"


def _first_line(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").splitlines()[0].strip()
    except (OSError, IndexError):
        return "?"


def stage_verdicts(case: "Case") -> List[Tuple[str, str]]:
    out = []
    if case.playbook_dir.is_dir():
        for pb in sorted(p for p in case.playbook_dir.iterdir() if p.is_dir()):
            for stage in sorted(p for p in pb.iterdir() if p.is_dir()):
                check = stage / "check.md"
                if check.is_file():
                    out.append((f"{pb.name}/{stage.name}", _first_line(check)))
    return out


def _artifact_summaries(case: "Case") -> List[Dict[str, Any]]:
    rows = []
    for path, payload in case.iter_artifacts():
        counts = Counter(f.get("severity", "info") for f in payload.get("findings", []))
        rows.append({"file": path.name, "module": payload.get("module", "?"),
                     "generated": payload.get("generated_utc", "?"), "counts": counts,
                     "total": sum(counts.values()), "findings": payload.get("findings", [])})
    return rows


def _write(path: Path, lines: List[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def _artifact_index(case: "Case", rows: List[Dict[str, Any]]) -> None:
    lines = [GENERATED, "# Artefatti", "",
             "Un file per esecuzione di modulo. Sono prove: non modificarle.", ""]
    for r in rows:
        lines.append(f"- [{r['file']}]({_link(r['file'])}) - {r['module']}, {r['total']} rilevamenti "
                     f"({_counts_text(r['counts'])}), {r['generated']}")
    if not rows:
        lines.append("Nessun artefatto.")
    _write(case.artifacts / "_index.md", lines)


def _external_index(case: "Case") -> None:
    hashes = case.custody_hashes()
    lines = [GENERATED, "# Output dei tool esterni", "",
             "Output grezzi, uno per cartella di tool. Lo SHA-256 e' quello registrato nella custodia.", ""]
    files = sorted(p for p in case.external.rglob("*") if p.is_file() and p.name != "_index.md")
    for p in files:
        rel = p.relative_to(case.external).as_posix()
        digest = hashes.get(str(p.resolve()))
        lines.append(f"- [{rel}]({_link(rel)}) - {p.stat().st_size} byte, "
                     f"sha256 {digest[:16] + '...' if digest else 'non registrato'}")
    if not files:
        lines.append("Nessun output esterno.")
    _write(case.external / "_index.md", lines)


def _entry_file(case: "Case", rows: List[Dict[str, Any]]) -> None:
    meta = case.meta
    total: Counter = Counter()
    for r in rows:
        total.update(r["counts"])
    modules = Counter(r["module"] for r in rows)
    entries, _ = case.custody_entries()

    report_json = case.reports / "report.json"
    report_line = "non ancora generato (`dtool report --case .`)"
    if (case.reports / "report.html").is_file() and report_json.is_file():
        report_line = "[reports/report.html](reports/report.html) e [report.json](reports/report.json)"

    lines = [
        GENERATED,
        f"# Caso: {meta.get('name', case.root.name)}",
        "",
        "Entry file del caso: dice dove si trova cosa e a che punto e'. Basta questo per orientarsi.",
        "",
        "## Stato (letto dal disco)",
        "",
        f"- ID `{meta.get('case_id')}`, aperto il {meta.get('opened_utc')} da {meta.get('analyst')} "
        f"su {meta.get('collector_host')} ({meta.get('collector_os')}).",
        f"- Esecuzioni: {len(rows)} artefatti da {len(modules)} moduli"
        + (f" ({', '.join(f'{m} x{n}' for m, n in sorted(modules.items()))})." if modules else "."),
        f"- Rilevamenti: {_counts_text(total)}.",
        f"- Report: {report_line}.",
        f"- Catena di custodia: {len(entries)} voci. Controllo d'integrita': `dtool verify --case .`",
    ]
    verdicts = stage_verdicts(case)
    if verdicts:
        lines += ["", "## Playbook", ""]
        lines += [f"- `{stage}`: {verdict}" for stage, verdict in verdicts]

    top: List[Tuple[int, str, str, str]] = []
    for r in rows:
        for f in r["findings"]:
            sev = f.get("severity", "info")
            if severity_rank(sev) >= severity_rank("high"):
                top.append((severity_rank(sev), sev, f.get("title", "?"), r["file"]))
    top.sort(key=lambda t: -t[0])
    lines += ["", "## Rilevamenti principali (alta e critica)", ""]
    if top:
        lines += [f"- [{sev.upper()}] {title} - `artifacts/{file}`" for _, sev, title, file in top[:MAX_TOP]]
        if len(top) > MAX_TOP:
            lines.append(f"- ... e altri {len(top) - MAX_TOP}: vedi `dtool report --case .`")
    else:
        lines.append("Nessun rilevamento di severita' alta o critica.")

    lines += [
        "",
        "## Dove cercare",
        "",
        "| Percorso | Contenuto |",
        "|---|---|",
        "| `case.json` | metadati del caso |",
        "| `custody.jsonl` | registro append-only di ogni azione con SHA-256 |",
        "| [artifacts/](artifacts/_index.md) | un JSON per esecuzione di modulo: dati e rilevamenti |",
        "| [external/](external/_index.md) | output grezzi di Hayabusa, Volatility, Plaso, ... |",
        "| `playbook/` | per ogni playbook: copia eseguita e `check.md` di ogni fase (prima riga = verdetto) |",
        "| `reports/` | report HTML e JSON |",
    ]
    if (case.root / "redacted").is_dir():
        lines.append("| `redacted/` | copie con segreti oscurati, da usare per condividere (`dtool redact --write`) |")
    lines += [
        "",
        "## Regole per chi lavora su questo caso",
        "",
        "- `artifacts/`, `external/` e `custody.jsonl` sono prove: non modificarli e non cancellarli. "
        "Ogni alterazione viene rilevata da `dtool verify --case .`.",
        "- Questo file e gli `_index.md` sono generati: non vanno modificati a mano.",
        "- Una nuova analisi aggiunge artefatti, non sostituisce i precedenti: `dtool <comando> --case .`",
        "- I rilevamenti sono indicatori da verificare, non conclusioni.",
        "- Prima di condividere un report all'esterno: `dtool redact --case .`",
    ]
    _write(case.root / "AGENTS.md", lines)


def write_generated_files(case: "Case") -> None:
    rows = _artifact_summaries(case)
    _artifact_index(case, rows)
    _external_index(case)
    _entry_file(case, rows)
