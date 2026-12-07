"""Verifica delle citazioni: ogni rilevamento che cita una riga sorgente deve poterla ritrovare.

Idea ripresa dal controllo delle citazioni di ICM ("ogni citazione deve comparire parola per
parola nella sua fonte"): un report forense e' credibile solo se ogni affermazione si puo'
riportare al file da cui viene. La verifica e' complementare alla catena di custodia: questa
dice che il file non e' cambiato, quella che la riga citata c'e' davvero.
"""

from __future__ import annotations

import gzip
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

from .case import Case

DEFANG_HINTS = ("[", "(.", "{.", "hxxp", "HXXP", "Hxxp")


def _norm(s: str) -> str:
    return " ".join(s.split())


def collect_citations(case: Case) -> List[Dict[str, Any]]:
    refs = []
    for path, payload in case.iter_artifacts():
        for f in payload.get("findings", []):
            c = (f.get("evidence") or {}).get("cite")
            if isinstance(c, dict) and c.get("file") and c.get("text"):
                refs.append({"artifact": path.name, "finding": f.get("title", "?"), "file": c["file"],
                             "text": _norm(str(c["text"])), "ignore_case": bool(c.get("ignore_case"))})
    return refs


def _scan_file(path: Path, pending: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Legge il file una volta sola e restituisce le citazioni non trovate."""
    from ..modules.ioc import refang

    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:  # type: ignore[operator]
        for line in fh:
            if not pending:
                break
            plain = _norm(line)
            refanged = _norm(refang(line)) if any(h in line for h in DEFANG_HINTS) else plain
            left = []
            for r in pending:
                if r["ignore_case"]:
                    needle, hay = r["text"].lower(), (plain.lower(), refanged.lower())
                else:
                    needle, hay = r["text"], (plain, refanged)
                if not any(needle in h for h in hay):
                    left.append(r)
            pending = left
    return pending


def verify_citations(case: Case) -> Dict[str, Any]:
    refs = collect_citations(case)
    by_file: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in refs:
        by_file[r["file"]].append(r)

    unverifiable: List[Dict[str, Any]] = []
    mismatched: List[Dict[str, Any]] = []
    for file, items in by_file.items():
        p = Path(file)
        if not p.is_file():
            unverifiable.extend({**r, "reason": "file sorgente non disponibile"} for r in items)
            continue
        try:
            mismatched.extend(_scan_file(p, list(items)))
        except OSError as exc:
            unverifiable.extend({**r, "reason": str(exc)} for r in items)
    verified = len(refs) - len(unverifiable) - len(mismatched)
    return {"checked": len(refs), "verified": verified, "unverifiable": unverifiable, "mismatched": mismatched}
