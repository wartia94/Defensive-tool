"""Controllo e redazione dei segreti nei file di un caso prima di condividerli.

Idea ripresa dalla lista "keep-out" di ICM (frasi che non devono comparire fuori dalle fonti):
un triage raccoglie righe di comando, URL e log che possono contenere password, token e chiavi,
e un report che le riporta finisce spesso in un ticket o in una mail. Qui si cercano

  - schemi di segreti noti (chiavi private, token, password in riga di comando, credenziali in URL);
  - le frasi di una lista keep-out fornita dall'analista (nomi di clienti, host interni, ...),
    una per riga, '#' per i commenti, parola intera e senza distinzione fra maiuscole e minuscole.

Il controllo non stampa mai i valori trovati, solo tipo, file e riga. `--write` produce copie
redatte in <caso>/redacted/ e le riscansiona per confermare che non resti nulla.
Non e' una garanzia: uno schema non riconosciuto passa. Rileggere sempre prima di inviare.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Pattern, Tuple

from .case import Case

TOKEN = "***REDATTO***"
NOT_REDACTED = r"(?!\*\*\*REDATTO\*\*\*)"  # una ricerca sulle copie redatte non deve ritrovare il segnaposto
# virgolette anche escapate (\" nel JSON, &quot; nell'HTML, \&quot; per JSON dentro HTML)
Q = r"""\\*(?:"|'|&quot;|&#x27;)"""
MAX_FILE = 50 * 1024 * 1024

# Ogni schema ha un gruppo `secret`: e' la parte che viene sostituita (altrimenti tutto il match).
SECRET_PATTERNS: List[Tuple[str, Pattern[str]]] = [
    ("chiave privata", re.compile(
        r"(?P<secret>-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\Z))",
        re.S)),
    ("chiave di accesso AWS", re.compile(r"\b(?P<secret>(?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("token GitHub", re.compile(r"\b(?P<secret>gh[pousr]_[A-Za-z0-9]{36,})\b")),
    ("token Slack", re.compile(r"\b(?P<secret>xox[abprs]-[A-Za-z0-9-]{10,})\b")),
    ("header Authorization", re.compile(
        r"(?i)\bauthorization\b\s*[:=]\s*(?:bearer|basic)\s+" + NOT_REDACTED + r"(?P<secret>[A-Za-z0-9._~+/=-]{8,})")),
    ("credenziali in un URL", re.compile(
        r"""(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@"'<>]+:""" + NOT_REDACTED + r"""(?P<secret>[^\s/@"'<>]+)@""")),
    ("password in riga di comando", re.compile(
        r"""(?i)\bsshpass\s+-p\s*""" + NOT_REDACTED + r"""(?P<secret>[^\s"']+)""")),
    ("password in riga di comando", re.compile(
        r"""(?i)\bmysql(?:dump|admin)?\b[^\n"]*?\s-p""" + NOT_REDACTED + r"""(?P<secret>[^\s"']{2,})""")),
    ("segreto in chiaro", re.compile(
        r"(?i)\b(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\b"
        + Q + r"?\s*[=:]\s*" + Q + r"?" + NOT_REDACTED + r"""(?P<secret>[^\s"',;&<>{}\[\])\\]{3,})""")),
]


def load_keep_out(path: Optional[Path]) -> List[Pattern[str]]:
    if not path:
        return []
    out = []
    for line in Path(path).read_text(encoding="utf-8-sig").splitlines():
        phrase = line.split("#", 1)[0].strip()
        if phrase:
            out.append(re.compile(r"(?<!\w)" + re.escape(phrase) + r"(?!\w)", re.I))
    return out


def find_spans(text: str, keep_out: List[Pattern[str]]) -> List[Tuple[str, int, int]]:
    """(tipo, inizio, fine) di ogni parte da oscurare, senza sovrapposizioni."""
    spans: List[Tuple[str, int, int]] = []
    for kind, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            spans.append((kind, m.start("secret"), m.end("secret")))
    for rx in keep_out:
        for m in rx.finditer(text):
            spans.append(("frase della lista keep-out", m.start(), m.end()))
    spans.sort(key=lambda s: (s[1], -s[2]))
    merged: List[Tuple[str, int, int]] = []
    for kind, start, end in spans:
        if merged and start < merged[-1][2]:
            if end > merged[-1][2]:
                merged[-1] = (merged[-1][0], merged[-1][1], end)
            continue
        merged.append((kind, start, end))
    return merged


def scan_text(text: str, keep_out: List[Pattern[str]]) -> List[Dict[str, Any]]:
    return [{"kind": kind, "line": text.count("\n", 0, start) + 1} for kind, start, _ in find_spans(text, keep_out)]


def redact_text(text: str, keep_out: List[Pattern[str]]) -> Tuple[str, int]:
    spans = find_spans(text, keep_out)
    for _, start, end in reversed(spans):
        text = text[:start] + TOKEN + text[end:]
    return text, len(spans)


def targets(case: Case, include_all: bool = False) -> List[Path]:
    files = sorted(case.reports.glob("*")) + [case.root / "AGENTS.md"]
    if include_all:
        for d in (case.artifacts, case.external, case.playbook_dir):
            if d.is_dir():
                files += sorted(p for p in d.rglob("*") if p.is_file())
    return [p for p in files if p.is_file()]


def _read(path: Path) -> Optional[str]:
    if path.stat().st_size > MAX_FILE:
        return None
    try:
        return path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return None


def check_case(case: Case, keep_out_path: Optional[Path] = None, include_all: bool = False) -> Dict[str, Any]:
    keep_out = load_keep_out(keep_out_path)
    hits: List[Dict[str, Any]] = []
    skipped: List[str] = []
    files = targets(case, include_all)
    for p in files:
        text = _read(p)
        if text is None:
            skipped.append(str(p.relative_to(case.root)))
            continue
        hits.extend({**h, "file": str(p.relative_to(case.root))} for h in scan_text(text, keep_out))
    return {"files": len(files) - len(skipped), "hits": hits, "skipped": skipped}


def write_redacted(case: Case, keep_out_path: Optional[Path] = None, include_all: bool = False) -> Dict[str, Any]:
    keep_out = load_keep_out(keep_out_path)
    out_root = case.root / "redacted"
    written: List[str] = []
    skipped: List[str] = []
    replacements = 0
    remaining: List[Dict[str, Any]] = []
    for p in targets(case, include_all):
        rel = p.relative_to(case.root)
        text = _read(p)
        if text is None:
            skipped.append(str(rel))
            continue
        clean, n = redact_text(text, keep_out)
        replacements += n
        dest = out_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(clean, encoding="utf-8", newline="\n")
        case.register_file(dest, action="redacted_copy", source=str(p.resolve()), replacements=n)
        written.append(str(rel))
        remaining.extend({**h, "file": str(rel)} for h in scan_text(clean, keep_out))
    case.refresh_index()
    return {"written": written, "replacements": replacements, "skipped": skipped, "remaining": remaining,
            "folder": str(out_root)}
