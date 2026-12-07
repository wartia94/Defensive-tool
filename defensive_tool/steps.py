"""Passi di analisi: un'unica implementazione usata sia dalla CLI sia dai playbook.

Ogni passo ha la forma  run_<nome>(case, emit, **parametri)  e consegna ogni risultato a
`emit(modulo, dati, rilevamenti)`, che lo salva come artefatto. I parametri (nome, default,
obbligatori) si leggono dalla firma della funzione: e' la fonte unica per validare i playbook.

Un passo segnala le condizioni attese (tool mancante, nessun file in ingresso) con
RuntimeError o FileNotFoundError; i playbook le trattano come "passo non disponibile" se il
passo e' marcato optional.
"""

from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .core.case import Case
from .core.findings import Finding

Emit = Callable[[str, Any, List[Finding]], Any]
TRUE = {"1", "true", "yes", "si", "sì", "on"}


def as_bool(value: Any) -> bool:
    return value.strip().lower() in TRUE if isinstance(value, str) else bool(value)


def as_list(value: Any) -> List[str]:
    if value is None:
        return []
    return [str(value)] if isinstance(value, (str, Path)) else [str(v) for v in value]


def _opt_int(value: Any) -> Optional[int]:
    return None if value in (None, "") else int(value)


# --- host live ----------------------------------------------------------------
def run_triage(case: Case, emit: Emit, hash_exe: Any = False) -> None:
    from .modules.triage import run_triage as _run

    data, findings = _run(hash_executables=as_bool(hash_exe))
    emit("triage", data, findings)


def run_persistence(case: Case, emit: Emit, recent_days: Any = 7) -> None:
    from .modules.persistence import run_persistence as _run

    data, findings = _run(recent_days=int(recent_days))
    emit("persistence", data, findings)


def run_osquery(case: Case, emit: Emit) -> None:
    from .modules import integrations as ig

    data, findings = ig.run_osquery(case)
    emit("osquery", data, findings)


# --- log, IOC, file ---------------------------------------------------------------
def run_logs(case: Case, emit: Emit, files: Any = (), threshold: Any = 10) -> None:
    from .modules.logs import analyze_auth, default_auth_logs, read_lines

    paths = [Path(p) for p in as_list(files)] or default_auth_logs()
    if not paths:
        raise RuntimeError("nessun log indicato e nessun auth.log/secure trovato in /var/log")
    for p in paths:
        if p.is_file():
            case.register_file(p, action="evidence_hashed", kind="log")
    data, findings = analyze_auth(read_lines(paths), brute_threshold=int(threshold))
    data["files"] = [str(p) for p in paths]
    emit("logs_auth", data, findings)


def run_ioc(case: Case, emit: Emit, files: Any, ioc_list: Any = None, enrich: Any = False,
            limit: Any = 25, private: Any = False) -> Dict[str, List[str]]:
    from .modules.ioc import enrich as _enrich
    from .modules.ioc import load_ioc_list, scan_text_sources

    known = load_ioc_list(Path(str(ioc_list))) if ioc_list else None
    sources = [Path(p) for p in as_list(files)]
    for p in sources:  # come per i log: l'input analizzato entra nella catena di custodia
        if p.is_file():
            case.register_file(p, action="evidence_hashed", kind="ioc_source")
    data, findings = scan_text_sources(sources, known, include_private=as_bool(private))
    if as_bool(enrich):
        results, extra = _enrich(data["iocs"], limit=int(limit))
        data["enrichment"] = results
        findings.extend(extra)
    emit("ioc", data, findings)
    return data["iocs"]


def run_hash(case: Case, emit: Emit, paths: Any, max_size: Any = None) -> None:
    from .modules.hashing import hash_tree, write_manifest

    targets = as_list(paths)
    entries: List[dict] = []
    for target in targets:
        entries.extend(hash_tree(Path(target), max_size=_opt_int(max_size)))
    manifest = write_manifest(entries, case.external_dir("hashes") / "manifest.json")
    case.register_file(manifest, action="hash_manifest", targets=targets, files=len(entries))
    errors = [e for e in entries if "error" in e]
    findings = [Finding("hashing", "info", f"Calcolati gli hash di {len(entries)} file", f"Manifest: {manifest}")]
    if errors:
        findings.append(Finding("hashing", "info", f"{len(errors)} file non leggibili", "", {"errors": errors[:50]}))
    emit("hashing", {"manifest": str(manifest), "files": len(entries)}, findings)


def run_yara(case: Case, emit: Emit, target: Any, rules: Any, max_size: Any = 100 * 1024 * 1024) -> None:
    from .modules.yara_scan import scan

    data, findings = scan(Path(str(target)), Path(str(rules)), max_size=int(max_size))
    emit("yara", data, findings)


# --- forense ---------------------------------------------------------------------------
def run_evtx(case: Case, emit: Emit, path: Any, engine: str = "native", sigma: Any = None,
             mapping: Any = None, rules: Any = None, bruteforce_threshold: Any = 10,
             min_level: str = "info") -> None:
    from .modules import integrations as ig

    if engine not in ("native", "sigma", "hayabusa", "chainsaw", "both"):
        raise RuntimeError(f"engine non valido: {engine} (native, sigma, hayabusa, chainsaw o both)")
    if engine == "sigma":
        from .core.sigma import LEVEL_ORDER, load_rules
        from .modules import sigma_scan, winevents

        if not sigma:
            raise RuntimeError("l'engine sigma richiede le regole: --sigma <cartella o file>")
        if min_level not in LEVEL_ORDER:
            raise RuntimeError(f"min_level non valido: {min_level} ({', '.join(LEVEL_ORDER)})")
        ruleset = load_rules(Path(str(sigma)), min_level=min_level)
        if not ruleset.rules:
            raise RuntimeError(f"nessuna regola Sigma utilizzabile in {sigma} "
                               f"(saltate: {len(ruleset.skipped)}; {ruleset.skipped_reasons()})")
        files = winevents.collect_files(Path(str(path)))
        if not files:
            raise FileNotFoundError(f"nessun file .evtx in {path}")
        data = {"files": [], "records": 0, "rules_loaded": len(ruleset.rules),
                "rules_skipped": len(ruleset.skipped), "skipped_reasons": ruleset.skipped_reasons()}
        findings: List[Finding] = []
        for f in files:
            case.register_file(f, action="evidence_hashed", kind="evtx")
            d, fs = sigma_scan.analyze(f, ruleset)
            data["files"].append(d)
            data["records"] += d["records"]
            findings += fs
        if ruleset.skipped:
            findings.append(Finding("sigma", "info", f"{len(ruleset.skipped)} regole Sigma non applicate",
                                    "; ".join(f"{n} x {why}" for why, n in list(ruleset.skipped_reasons().items())[:6])))
        emit("sigma", data, findings)
        return
    if engine == "native":
        from .modules import winevents

        files = winevents.collect_files(Path(str(path)))
        if not files:
            raise FileNotFoundError(f"nessun file .evtx in {path}")
        for f in files:  # gli input entrano nella catena di custodia prima dell'analisi
            case.register_file(f, action="evidence_hashed", kind="evtx")
        data = {"files": [], "records": 0, "bad_records": 0}
        findings = []
        for f in files:
            d, fs = winevents.analyze(f, bruteforce_threshold=int(bruteforce_threshold))
            data["files"].append(d)
            data["records"] += d["records"]
            data["bad_records"] += d["bad_records"]
            findings += fs
        emit("evtx_native", data, findings)
        return
    if engine in ("chainsaw", "both") and not (sigma and mapping):
        raise RuntimeError("Chainsaw richiede sigma e mapping")
    if engine in ("hayabusa", "both"):
        data, findings = ig.run_hayabusa(case, Path(str(path)))
        emit("hayabusa", data, findings)
    if engine in ("chainsaw", "both"):
        data, findings = ig.run_chainsaw(case, Path(str(path)), Path(str(sigma)), Path(str(mapping)),
                                         Path(str(rules)) if rules else None)
        emit("chainsaw", data, findings)


def run_memory(case: Case, emit: Emit, image: Any, os: str = "windows", plugins: Any = None,
               symbols: Any = None) -> None:
    from .modules import integrations as ig

    if os not in ig.DEFAULT_VOL_PLUGINS:
        raise RuntimeError(f"os non valido: {os} ({', '.join(ig.DEFAULT_VOL_PLUGINS)})")
    chosen = as_list(plugins) or ig.DEFAULT_VOL_PLUGINS[os]
    data, findings = ig.run_volatility(case, Path(str(image)), chosen, Path(str(symbols)) if symbols else None)
    emit("volatility3", data, findings)


def run_timeline(case: Case, emit: Emit, source: Any, engine: str = "plaso", offset: Any = None) -> None:
    from .modules import integrations as ig

    if engine == "plaso":
        data, findings = ig.run_plaso(case, Path(str(source)))
        emit("plaso", data, findings)
    elif engine == "sleuthkit":
        data, findings = ig.run_fls_bodyfile(case, Path(str(source)), _opt_int(offset))
        emit("sleuthkit", data, findings)
    else:
        raise RuntimeError(f"engine non valido: {engine} (plaso o sleuthkit)")


def run_graph(case: Case, emit: Emit) -> None:
    """Correla gli artefatti gia' prodotti e scrive il grafo (graph.html/graph.json)."""
    from .core.graph import run_graph as _run

    _run(case)


def run_report(case: Case, emit: Emit) -> None:
    from .core.report import build_report

    build_report(case)


STEPS: Dict[str, Callable[..., Any]] = {
    "triage": run_triage,
    "persistence": run_persistence,
    "osquery": run_osquery,
    "logs": run_logs,
    "ioc": run_ioc,
    "hash": run_hash,
    "yara": run_yara,
    "evtx": run_evtx,
    "memory": run_memory,
    "timeline": run_timeline,
    "graph": run_graph,
    "report": run_report,
}


def step_signature(module: str) -> Tuple[Set[str], Set[str]]:
    """(parametri ammessi, parametri obbligatori) di un passo, dalla firma della funzione."""
    params = list(inspect.signature(STEPS[module]).parameters.values())[2:]  # salta case, emit
    return {p.name for p in params}, {p.name for p in params if p.default is inspect.Parameter.empty}
