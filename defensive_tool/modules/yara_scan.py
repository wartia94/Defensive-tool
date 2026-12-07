"""Scansione YARA di file e cartelle.

Usa yara-python se installato (pip install "defensive-tool[yara]"),
altrimenti il binario `yara` se presente nel PATH.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Tuple

from ..core.findings import SEVERITIES, Finding
from ..core.runner import find_binary, run

MODULE = "yara"
DEFAULT_MAX_SIZE = 100 * 1024 * 1024


def _rule_files(rules: Path) -> List[Path]:
    if rules.is_file():
        return [rules]
    return sorted(p for p in rules.rglob("*") if p.suffix.lower() in (".yar", ".yara"))


def _target_files(target: Path, max_size: int) -> List[Path]:
    if target.is_file():
        return [target]
    out = []
    for dp, _, names in os.walk(target, followlinks=False):
        for n in names:
            p = Path(dp) / n
            try:
                if p.is_file() and not p.is_symlink() and p.stat().st_size <= max_size:
                    out.append(p)
            except OSError:
                continue
    return out


def scan(target: Path, rules: Path, max_size: int = DEFAULT_MAX_SIZE) -> Tuple[Dict[str, Any], List[Finding]]:
    target, rules = Path(target), Path(rules)
    rule_files = _rule_files(rules)
    if not rule_files:
        raise FileNotFoundError(f"nessuna regola .yar/.yara in {rules}")
    try:
        import yara  # type: ignore
    except ImportError:
        yara = None

    matches: List[Dict[str, Any]] = []
    errors: List[str] = []
    engine = "yara-python" if yara else "yara-cli"

    if yara:
        compiled = yara.compile(filepaths={f"r{i}": str(p) for i, p in enumerate(rule_files)})
        for f in _target_files(target, max_size):
            try:
                for m in compiled.match(str(f), timeout=60):
                    matches.append({"file": str(f), "rule": m.rule, "tags": list(m.tags), "meta": dict(m.meta)})
            except Exception as exc:  # file bloccati, permessi, timeout
                errors.append(f"{f}: {exc}")
    else:
        binary = find_binary(["yara", "yara64", "yara64.exe", "yara.exe"])
        if not binary:
            raise RuntimeError("YARA non disponibile: installare yara-python o il binario yara")
        for rf in rule_files:
            args = [binary, "-w", "-r", str(rf), str(target)] if target.is_dir() else [binary, "-w", str(rf), str(target)]
            res = run(args, timeout=3600)
            if res.stderr.strip():
                errors.append(res.stderr.strip()[-2000:])
            for line in res.stdout.splitlines():
                parts = line.split(" ", 1)
                if len(parts) == 2:
                    matches.append({"file": parts[1], "rule": parts[0], "rules_file": str(rf)})

    findings = []
    for m in matches:
        # la severita' si puo' indicare nella sezione meta della regola (severity = "medium")
        sev = str((m.get("meta") or {}).get("severity", "high")).lower()
        if sev not in SEVERITIES:
            sev = "high"
        desc = (m.get("meta") or {}).get("description")
        findings.append(Finding(MODULE, sev, f"Regola YARA {m['rule']} su {Path(m['file']).name}",
                                f"{desc + ' - ' if desc else ''}File: {m['file']}", m))
    if errors:
        findings.append(Finding(MODULE, "info", f"{len(errors)} errori durante la scansione",
                                "File non leggibili o regole con avvisi.", {"errors": errors[:50]}))
    return {"engine": engine, "rules": [str(r) for r in rule_files], "target": str(target),
            "matches": matches, "errors": errors}, findings
