"""Playbook: sequenze di passi di analisi con un controllo dopo ogni fase.

Ripreso dal metodo ICM (cartelle numerate come architettura dell'agente): ogni fase produce
file leggibili, termina con un verdetto scritto su disco e un fallimento ferma la corsa, cosi'
un errore non viene amplificato dalle fasi successive. Lo stato del lavoro e' sempre leggibile
dal disco: `playbook/<nome>/<fase>/check.md`, prima riga `pass`, `fail: <motivo>` o `skipped: <motivo>`.

Formato (JSON):

    {
      "name": "linux-ir",
      "description": "...",
      "platforms": ["Linux"],                    # facoltativo: avviso se l'OS e' diverso
      "vars": {"brute_threshold": "10", "image": null},   # null = obbligatoria (--var image=...)
      "steps": [
        {"id": "01_triage",                      # univoco, nome della cartella di fase
         "title": "Triage live",                 # facoltativo
         "module": "triage",                     # un passo di steps.STEPS
         "params": {"hash_exe": true},           # parametri del passo; "${var}" per le variabili
         "optional": false,                      # true: tool/file mancante = skipped, non fail
         "on_fail": "stop",                      # stop (default) | continue
         "check": {"fail_on_severity": "critical"}}   # facoltativo: fallisce se c'e' un rilevamento >= soglia
      ]
    }
"""

from __future__ import annotations

import json
import platform
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import steps
from .core.case import Case
from .core.findings import SEVERITIES, Finding, severity_rank

BUILTIN_DIR = Path(__file__).parent / "playbooks"
ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
VAR_RE = re.compile(r"\$\{(\w+)\}")
STEP_KEYS = {"id", "title", "module", "params", "optional", "on_fail", "check"}
TOP_KEYS = {"name", "description", "platforms", "vars", "steps"}
EXPECTED_ERRORS = (RuntimeError, FileNotFoundError)


class PlaybookError(Exception):
    def __init__(self, problems: List[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


# --- caricamento e validazione ---------------------------------------------------------
def builtin_names() -> List[str]:
    return sorted(p.stem for p in BUILTIN_DIR.glob("*.json"))


def load_playbook(name_or_path: str) -> Dict[str, Any]:
    path = Path(name_or_path)
    if not path.is_file():
        path = BUILTIN_DIR / f"{name_or_path}.json"
    if not path.is_file():
        raise PlaybookError([f"playbook non trovato: {name_or_path} (integrati: {', '.join(builtin_names())})"])
    try:
        pb = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PlaybookError([f"{path}: JSON non valido ({exc})"])
    if not isinstance(pb, dict):
        raise PlaybookError([f"{path}: il playbook deve essere un oggetto JSON"])
    pb["_source"] = str(path)
    return pb


def _subst(value: Any, variables: Dict[str, str]) -> Any:
    if isinstance(value, str):
        return VAR_RE.sub(lambda m: variables[m.group(1)], value)
    if isinstance(value, list):
        return [_subst(v, variables) for v in value]
    if isinstance(value, dict):
        return {k: _subst(v, variables) for k, v in value.items()}
    return value


def _placeholders(value: Any) -> List[str]:
    if isinstance(value, str):
        return VAR_RE.findall(value)
    if isinstance(value, list):
        return [n for v in value for n in _placeholders(v)]
    if isinstance(value, dict):
        return [n for v in value.values() for n in _placeholders(v)]
    return []


def resolve(pb: Dict[str, Any], provided: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
    """Valida tutto il playbook prima di eseguire qualsiasi cosa e restituisce i passi con
    le variabili sostituite. Tutti i problemi vengono riportati insieme."""
    provided = dict(provided or {})
    problems: List[str] = []

    for k in sorted(set(pb) - TOP_KEYS - {"_source"}):
        problems.append(f"chiave sconosciuta nel playbook: {k}")
    if not isinstance(pb.get("name"), str) or not pb.get("name"):
        problems.append("manca il campo name")
    elif not ID_RE.match(pb["name"]):
        problems.append(f"name non valido: {pb['name']} (lettere, cifre, _ e -)")
    raw_steps = pb.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        problems.append("steps deve essere una lista non vuota")
        raw_steps = []

    declared = pb.get("vars") or {}
    if not isinstance(declared, dict):
        problems.append("vars deve essere un oggetto")
        declared = {}
    variables: Dict[str, str] = {}
    for name, default in declared.items():
        if name in provided:
            variables[name] = str(provided.pop(name))
        elif default is None:
            problems.append(f"variabile obbligatoria mancante: {name} (usare --var {name}=...)")
        else:
            variables[name] = str(default)
    for name in sorted(provided):
        problems.append(f"variabile non dichiarata nel playbook: {name}")

    resolved: List[Dict[str, Any]] = []
    seen: set = set()
    for i, step in enumerate(raw_steps, 1):
        where = f"fase {i}"
        if not isinstance(step, dict):
            problems.append(f"{where}: deve essere un oggetto")
            continue
        sid = step.get("id")
        where = f"fase {sid or i}"
        if not isinstance(sid, str) or not ID_RE.match(sid):
            problems.append(f"{where}: id mancante o non valido (lettere, cifre, _ e -)")
        elif sid in seen:
            problems.append(f"{where}: id duplicato")
        seen.add(sid)
        for k in sorted(set(step) - STEP_KEYS):
            problems.append(f"{where}: chiave sconosciuta: {k}")
        module = step.get("module")
        if module not in steps.STEPS:
            problems.append(f"{where}: modulo sconosciuto: {module} (disponibili: {', '.join(steps.STEPS)})")
            continue
        params = step.get("params") or {}
        if not isinstance(params, dict):
            problems.append(f"{where}: params deve essere un oggetto")
            continue
        for n in sorted(set(_placeholders(params)) - set(declared)):
            problems.append(f"{where}: variabile ${{{n}}} non dichiarata in vars")
        allowed, required = steps.step_signature(module)
        for k in sorted(set(params) - allowed):
            problems.append(f"{where}: parametro sconosciuto per {module}: {k} (ammessi: {', '.join(sorted(allowed)) or 'nessuno'})")
        for k in sorted(required - set(params)):
            problems.append(f"{where}: parametro obbligatorio mancante per {module}: {k}")
        if step.get("on_fail", "stop") not in ("stop", "continue"):
            problems.append(f"{where}: on_fail deve essere stop o continue")
        if not isinstance(step.get("optional", False), bool):
            problems.append(f"{where}: optional deve essere true o false")
        check = step.get("check") or {}
        if not isinstance(check, dict) or set(check) - {"fail_on_severity"}:
            problems.append(f"{where}: check ammette solo fail_on_severity")
        elif check.get("fail_on_severity") not in (None, *SEVERITIES):
            problems.append(f"{where}: fail_on_severity deve essere una di {', '.join(SEVERITIES)}")
        if not problems:
            resolved.append({**step, "params": _subst(params, variables)})
    if problems:
        raise PlaybookError(problems)
    return resolved


# --- esecuzione -----------------------------------------------------------------------------
def _verdict_line(status: str, reason: str) -> str:
    reason = " ".join(reason.split())
    return status if status in ("pass", "pending") else f"{status}: {reason}"


def _write_check(case: Case, stage_dir: Path, header: str, status: str, reason: str = "",
                 details: Optional[List[str]] = None) -> None:
    lines = [_verdict_line(status, reason), "", f"# {header}", ""] + (details or [])
    path = stage_dir / "check.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    case.register_file(path, action="stage_check", status=status)


def _counts(findings: List[Finding]) -> str:
    c = Counter(f.severity for f in findings)
    return ", ".join(f"{s} {c[s]}" for s in reversed(SEVERITIES) if c.get(s)) or "nessuno"


def run_playbook(case: Case, pb: Dict[str, Any], provided: Optional[Dict[str, str]] = None,
                 log: Callable[[str], None] = print) -> Dict[str, Any]:
    resolved = resolve(pb, provided)
    name = pb["name"]
    allowed_os = pb.get("platforms")
    if allowed_os and platform.system() not in allowed_os:
        log(f"Avviso: il playbook e' pensato per {', '.join(allowed_os)}, questo sistema e' {platform.system()}.")

    pb_dir = case.playbook_dir / name
    pb_dir.mkdir(parents=True, exist_ok=True)
    copy = pb_dir / "playbook.json"
    copy.write_text(json.dumps({k: v for k, v in pb.items() if k != "_source"}, indent=2, ensure_ascii=False),
                    encoding="utf-8")
    case.register_file(copy, action="playbook_copy", name=name)
    case.record("playbook_started", name=name, source=pb.get("_source"), steps=[s["id"] for s in resolved])

    for s in resolved:  # lo stato e' su disco fin dall'inizio: pending = non ancora eseguita
        d = pb_dir / s["id"]
        d.mkdir(exist_ok=True)
        _write_check(case, d, f"{s['id']} - {s.get('title', s['module'])}", "pending")
    case.refresh_index()

    results: List[Dict[str, Any]] = []
    stopped_at: Optional[str] = None
    for pos, s in enumerate(resolved):
        sid, module = s["id"], s["module"]
        stage = pb_dir / sid
        collected: List[Finding] = []
        artifacts: List[str] = []

        def emit(mod: str, data: Any, findings: List[Finding]) -> None:
            findings = list(findings)
            artifacts.append(case.save_artifact(mod, data, findings).name)
            collected.extend(findings)

        log(f"[{sid}] {s.get('title', module)}...")
        status, reason = "pass", ""
        started = time.monotonic()
        try:
            steps.STEPS[module](case, emit, **s["params"])
        except EXPECTED_ERRORS as exc:
            status, reason = ("skipped", str(exc)) if s.get("optional") else ("fail", str(exc))
        except Exception as exc:  # un errore imprevisto e' sempre un fallimento, anche se optional
            status, reason = "fail", f"{type(exc).__name__}: {exc}"
        gate = (s.get("check") or {}).get("fail_on_severity")
        if status == "pass" and gate:
            hits = [f for f in collected if severity_rank(f.severity) >= severity_rank(gate)]
            if hits:
                status, reason = "fail", f"{len(hits)} rilevamenti di severita' {gate} o superiore"
        elapsed = time.monotonic() - started

        control = "fallisce da severita' " + gate if gate else "nessuna soglia; fallisce solo per errore"
        details = [f"- Modulo: `{module}`", f"- Esito: {_verdict_line(status, reason)}",
                   f"- Durata: {elapsed:.1f} s",
                   f"- Artefatti: {', '.join(f'`{a}`' for a in artifacts) or 'nessuno'}",
                   f"- Rilevamenti: {_counts(collected)}",
                   f"- Controllo: {control}",
                   f"- Se fallisce: {s.get('on_fail', 'stop')}"]
        _write_check(case, stage, f"{sid} - {s.get('title', module)}", status, reason, details)
        results.append({"id": sid, "module": module, "status": status, "reason": reason,
                        "artifacts": artifacts, "findings": len(collected)})
        log(f"  -> {status}" + (f": {reason}" if reason else "") + f" ({len(collected)} rilevamenti)")

        if status == "fail" and s.get("on_fail", "stop") == "stop":
            stopped_at = sid
            for rest in resolved[pos + 1:]:
                _write_check(case, pb_dir / rest["id"], f"{rest['id']} - {rest.get('title', rest['module'])}",
                             "skipped", f"playbook fermato alla fase {sid}")
                results.append({"id": rest["id"], "module": rest["module"], "status": "skipped",
                                "reason": f"playbook fermato alla fase {sid}", "artifacts": [], "findings": 0})
            break

    failed = [r["id"] for r in results if r["status"] == "fail"]
    case.record("playbook_finished", name=name, failed=failed, stopped_at=stopped_at,
                results={r["id"]: r["status"] for r in results})
    case.refresh_index()
    return {"name": name, "results": results, "failed": failed, "stopped_at": stopped_at}
