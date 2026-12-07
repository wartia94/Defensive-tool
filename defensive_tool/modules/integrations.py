"""Integrazione con i tool blue team esterni.

Ogni wrapper verifica che il tool sia installato, lo esegue senza shell,
salva l'output grezzo nella cartella del caso (external/<tool>/), ne
registra l'hash nella catena di custodia e ricava i rilevamenti principali.

Tool supportati:
    chainsaw     hunting su EVTX con regole Sigma          https://github.com/WithSecureLabs/chainsaw
    hayabusa     timeline e detection su EVTX              https://github.com/Yamato-Security/hayabusa
    volatility3  analisi della memoria RAM                 https://github.com/volatilityfoundation/volatility3
    plaso        super-timeline da disco/immagini          https://github.com/log2timeline/plaso
    osquery      interrogazioni SQL sullo stato dell'host  https://osquery.io
    yara         firme sui file                            https://virustotal.github.io/yara/
    sleuthkit    file system forense (fls, icat, ...)      https://sleuthkit.org
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..core.case import Case
from ..core.findings import Finding
from ..core.runner import ToolResult, find_binary, run


@dataclass
class ExternalTool:
    key: str
    binaries: Sequence[str]
    purpose: str
    url: str
    platforms: Sequence[str] = field(default_factory=lambda: ("Linux", "Windows", "Darwin"))

    def locate(self) -> Optional[str]:
        return find_binary(self.binaries)


TOOLS: Dict[str, ExternalTool] = {t.key: t for t in [
    ExternalTool("chainsaw", ["chainsaw", "chainsaw.exe"], "Hunting Sigma su log EVTX",
                 "https://github.com/WithSecureLabs/chainsaw"),
    ExternalTool("hayabusa", ["hayabusa", "hayabusa.exe"], "Timeline e detection su EVTX",
                 "https://github.com/Yamato-Security/hayabusa"),
    ExternalTool("volatility3", ["vol", "vol.py", "volatility3", "vol.exe"], "Analisi della memoria",
                 "https://github.com/volatilityfoundation/volatility3"),
    ExternalTool("plaso", ["log2timeline.py", "log2timeline"], "Super-timeline forense",
                 "https://github.com/log2timeline/plaso"),
    ExternalTool("psort", ["psort.py", "psort"], "Esportazione timeline Plaso",
                 "https://github.com/log2timeline/plaso"),
    ExternalTool("osquery", ["osqueryi", "osqueryi.exe"], "Query SQL sullo stato dell'host",
                 "https://osquery.io"),
    ExternalTool("yara", ["yara", "yara64", "yara.exe", "yara64.exe"], "Firme YARA sui file",
                 "https://virustotal.github.io/yara/"),
    ExternalTool("sleuthkit", ["fls", "fls.exe"], "Analisi file system (The Sleuth Kit)",
                 "https://sleuthkit.org"),
]}


def check_tools() -> List[Dict[str, Any]]:
    return [{"tool": t.key, "path": t.locate(), "purpose": t.purpose, "url": t.url} for t in TOOLS.values()]


def _require(key: str) -> str:
    path = TOOLS[key].locate()
    if not path:
        raise RuntimeError(f"{key} non trovato nel PATH. Installazione: {TOOLS[key].url}")
    return path


def _log_run(case: Case, tool: str, res: ToolResult, outputs: Sequence[Path]) -> None:
    case.record("external_tool_run", tool=tool, cmd=res.cmd, returncode=res.returncode,
                duration_s=round(res.duration_s, 2), error=res.error)
    for o in outputs:
        if Path(o).is_file():
            case.register_file(Path(o), action="external_output", tool=tool)


def _tool_finding(module: str, res: ToolResult) -> List[Finding]:
    if res.ok:
        return []
    return [Finding(module, "info", f"{module}: esecuzione non riuscita",
                    res.error or f"codice di uscita {res.returncode}", {"stderr": res.stderr[-3000:]})]


# --- Chainsaw ---------------------------------------------------------------
def run_chainsaw(case: Case, evtx: Path, sigma: Path, mapping: Path,
                 rules: Optional[Path] = None, extra: Sequence[str] = ()) -> Tuple[Dict[str, Any], List[Finding]]:
    binary = _require("chainsaw")
    out = case.external_dir("chainsaw") / "hunt.json"
    cmd = [binary, "hunt", str(evtx), "-s", str(sigma), "--mapping", str(mapping), "--json", "-o", str(out), "-q"]
    if rules:
        cmd += ["-r", str(rules)]
    cmd += list(extra)
    res = run(cmd)
    _log_run(case, "chainsaw", res, [out])
    findings = _tool_finding("chainsaw", res)
    detections: List[Dict[str, Any]] = []
    if out.is_file():
        try:
            detections = json.loads(out.read_text(encoding="utf-8") or "[]")
        except json.JSONDecodeError:
            detections = []
    level_map = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "info"}
    grouped: Dict[Tuple[str, str], int] = {}
    for d in detections:
        key = (d.get("name", "?"), str(d.get("level", "info")).lower())
        grouped[key] = grouped.get(key, 0) + 1
    for (name, level), n in sorted(grouped.items(), key=lambda kv: -kv[1]):
        findings.append(Finding("chainsaw", level_map.get(level, "info"), f"Sigma: {name}",
                                f"{n} eventi corrispondenti.", {"rule": name, "count": n}))
    return {"command": res.to_dict(), "output": str(out), "detections": len(detections)}, findings


# --- Hayabusa ---------------------------------------------------------------
def run_hayabusa(case: Case, evtx: Path, extra: Sequence[str] = ()) -> Tuple[Dict[str, Any], List[Finding]]:
    binary = _require("hayabusa")
    out = case.external_dir("hayabusa") / "timeline.csv"
    if out.exists():
        out.unlink()
    flag = "-d" if Path(evtx).is_dir() else "-f"
    # -w salta la procedura guidata interattiva, -q e -C riducono l'output a terminale
    cmd = [binary, "csv-timeline", flag, str(evtx), "-o", str(out), "-w", "-q", "-C", *extra]
    res = run(cmd)
    _log_run(case, "hayabusa", res, [out])
    findings = _tool_finding("hayabusa", res)
    level_map = {"crit": "critical", "critical": "critical", "high": "high", "med": "medium",
                 "medium": "medium", "low": "low", "info": "info", "informational": "info"}
    grouped: Dict[Tuple[str, str], int] = {}
    rows = 0
    if out.is_file():
        with open(out, newline="", encoding="utf-8", errors="replace") as fh:
            for row in csv.DictReader(fh):
                rows += 1
                key = (row.get("RuleTitle", "?"), level_map.get(str(row.get("Level", "info")).lower(), "info"))
                grouped[key] = grouped.get(key, 0) + 1
    for (title, level), n in sorted(grouped.items(), key=lambda kv: -kv[1]):
        if level != "info":
            findings.append(Finding("hayabusa", level, f"Hayabusa: {title}", f"{n} eventi.",
                                    {"rule": title, "count": n}))
    return {"command": res.to_dict(), "output": str(out), "rows": rows}, findings


# --- Volatility 3 -------------------------------------------------------------
DEFAULT_VOL_PLUGINS = {
    "windows": ["windows.info", "windows.pslist", "windows.pstree", "windows.cmdline", "windows.netscan",
                "windows.malfind", "windows.svcscan"],
    "linux": ["linux.pslist", "linux.bash", "linux.lsof", "linux.malfind"],
    "mac": ["mac.pslist", "mac.bash", "mac.lsof", "mac.malfind"],
}


def run_volatility(case: Case, image: Path, plugins: Sequence[str],
                   symbols: Optional[Path] = None) -> Tuple[Dict[str, Any], List[Finding]]:
    binary = _require("volatility3")
    outdir = case.external_dir("volatility3")
    case.register_file(Path(image), action="evidence_hashed", kind="memory_image")
    summary: Dict[str, Any] = {}
    findings: List[Finding] = []
    for plugin in plugins:
        out = outdir / f"{plugin}.json"
        cmd = [binary, "-q", "-r", "json", "-f", str(image)]
        if symbols:
            cmd += ["-s", str(symbols)]
        cmd.append(plugin)
        res = run(cmd, timeout=7200)
        out.write_text(res.stdout, encoding="utf-8")
        _log_run(case, f"volatility3:{plugin}", res, [out])
        findings.extend(_tool_finding(f"volatility3:{plugin}", res))
        try:
            rows = json.loads(res.stdout) if res.stdout.strip() else []
        except json.JSONDecodeError:
            rows = []
        summary[plugin] = {"rows": len(rows), "output": str(out), "ok": res.ok}
        if plugin.endswith(".malfind") and rows:
            procs = sorted({f"{r.get('Process')} ({r.get('PID')})" for r in rows if isinstance(r, dict)})
            findings.append(Finding("volatility3", "high", f"malfind: {len(rows)} regioni di memoria sospette",
                                    "Regioni eseguibili e scrivibili non mappate su file: possibile injection.",
                                    {"processes": procs[:100]}))
    return summary, findings


# --- Plaso ------------------------------------------------------------------
def run_plaso(case: Case, source: Path, extra: Sequence[str] = ()) -> Tuple[Dict[str, Any], List[Finding]]:
    l2t = _require("plaso")
    psort = _require("psort")
    outdir = case.external_dir("plaso")
    storage = outdir / "timeline.plaso"
    csv_out = outdir / "timeline.csv"
    res1 = run([l2t, "--status_view", "none", "--unattended", "--storage_file", str(storage), *extra, str(source)],
               timeout=6 * 3600)
    _log_run(case, "log2timeline", res1, [storage])
    res2 = run([psort, "--status_view", "none", "--unattended", "-o", "dynamic", "-w", str(csv_out), str(storage)],
               timeout=6 * 3600)
    _log_run(case, "psort", res2, [csv_out])
    findings = _tool_finding("log2timeline", res1) + _tool_finding("psort", res2)
    if csv_out.is_file():
        findings.append(Finding("plaso", "info", "Super-timeline creata",
                                f"Aprire {csv_out} con Timeline Explorer o un foglio di calcolo."))
    return {"log2timeline": res1.to_dict(), "psort": res2.to_dict(), "timeline": str(csv_out)}, findings


# --- osquery -----------------------------------------------------------------
OSQUERY_PACK = {
    "listening_ports": "SELECT p.pid, p.name, p.path, l.address, l.port, l.protocol FROM listening_ports l "
                       "JOIN processes p USING (pid) WHERE l.port != 0;",
    "processes_without_binary": "SELECT pid, name, path, cmdline FROM processes WHERE on_disk = 0;",
    "logged_in_users": "SELECT * FROM logged_in_users;",
    "startup_items": "SELECT name, path, source, status FROM startup_items;",
}


def run_osquery(case: Case, queries: Optional[Dict[str, str]] = None) -> Tuple[Dict[str, Any], List[Finding]]:
    binary = _require("osquery")
    queries = queries or OSQUERY_PACK
    outdir = case.external_dir("osquery")
    results: Dict[str, Any] = {}
    findings: List[Finding] = []
    for name, sql in queries.items():
        res = run([binary, "--json", sql], timeout=600)
        out = outdir / f"{name}.json"
        out.write_text(res.stdout, encoding="utf-8")
        _log_run(case, f"osquery:{name}", res, [out])
        try:
            rows = json.loads(res.stdout) if res.stdout.strip() else []
        except json.JSONDecodeError:
            rows = []
        results[name] = rows
        # la tabella startup_items non esiste su tutte le piattaforme/versioni
        if not res.ok and "no such table" not in res.stderr:
            findings.extend(_tool_finding(f"osquery:{name}", res))
        if name == "processes_without_binary" and rows:
            findings.append(Finding("osquery", "high", f"{len(rows)} processi senza eseguibile su disco",
                                    "Il binario e' stato cancellato dopo l'avvio.", {"processes": rows[:50]}))
    return results, findings


# --- The Sleuth Kit -------------------------------------------------------------
def run_fls_bodyfile(case: Case, image: Path, offset: Optional[int] = None) -> Tuple[Dict[str, Any], List[Finding]]:
    """Genera un bodyfile (fls -r -m /) da un'immagine disco, base per una timeline MAC."""
    binary = _require("sleuthkit")
    case.register_file(Path(image), action="evidence_hashed", kind="disk_image")
    out = case.external_dir("sleuthkit") / "bodyfile.txt"
    cmd = [binary, "-r", "-m", "/"]
    if offset is not None:
        cmd += ["-o", str(offset)]
    cmd.append(str(image))
    res = run(cmd, timeout=6 * 3600)
    out.write_text(res.stdout, encoding="utf-8")
    _log_run(case, "fls", res, [out])
    entries = sum(1 for _ in res.stdout.splitlines())
    return {"command": res.to_dict(max_output=2000), "bodyfile": str(out), "entries": entries}, _tool_finding("fls", res)
