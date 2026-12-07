"""Triage live dell'host: sistema, utenti, processi, connessioni di rete.

Tutte le operazioni sono in sola lettura. Senza privilegi di amministratore
alcuni dati (processi di altri utenti, connessioni su macOS) restano incompleti:
il modulo lo segnala invece di fallire.
"""

from __future__ import annotations

import ipaddress
import platform
import socket
from datetime import datetime, timezone
from pathlib import PurePath
from typing import Any, Dict, List, Optional, Tuple

import psutil

from ..core.findings import Finding
from .hashing import hash_file

MODULE = "triage"

# Percorsi normalizzati in minuscolo e con "/" come separatore
TEMP_MARKERS = (
    "/tmp/", "/var/tmp/", "/dev/shm/",
    "/appdata/local/temp/", "/windows/temp/", "/users/public/",
    "/private/tmp/",
)
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "nc", "ncat", "netcat", "socat",
          "cmd.exe", "powershell.exe", "pwsh.exe", "pwsh", "python", "python3", "perl", "ruby"}
LOLBINS = {"mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
           "wscript.exe", "cscript.exe", "installutil.exe", "msbuild.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}


def _iso(ts: Optional[float]) -> Optional[str]:
    if not ts:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    return addr.is_global


def system_info() -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "machine": platform.machine(),
        "boot_time_utc": _iso(psutil.boot_time()),
        "collected_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "users": [],
        "interfaces": {},
    }
    try:
        info["users"] = [
            {"name": u.name, "terminal": u.terminal, "host": u.host, "started_utc": _iso(u.started)}
            for u in psutil.users()
        ]
    except Exception as exc:  # pragma: no cover
        info["users_error"] = str(exc)
    for name, addrs in psutil.net_if_addrs().items():
        info["interfaces"][name] = [a.address for a in addrs if a.family in (socket.AF_INET, socket.AF_INET6)]
    return info


def list_processes(hash_executables: bool = False) -> Tuple[List[Dict[str, Any]], int]:
    attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time", "status"]
    procs: List[Dict[str, Any]] = []
    denied = 0
    hash_cache: Dict[str, Optional[str]] = {}
    for p in psutil.process_iter(attrs, ad_value=None):
        info = dict(p.info)
        if info.get("exe") is None and info.get("cmdline") is None:
            denied += 1
        info["cmdline"] = " ".join(info.get("cmdline") or [])
        info["create_time_utc"] = _iso(info.pop("create_time", None))
        exe = info.get("exe")
        if hash_executables and exe:
            if exe not in hash_cache:
                try:
                    hash_cache[exe] = hash_file(exe, ("sha256",))["sha256"]
                except OSError:
                    hash_cache[exe] = None
            info["exe_sha256"] = hash_cache[exe]
        procs.append(info)
    return procs, denied


def list_connections() -> Tuple[List[Dict[str, Any]], Optional[str]]:
    conns = []
    error = None
    raw: List[Tuple[Optional[int], Any]] = []
    try:
        raw = [(c.pid, c) for c in psutil.net_connections(kind="inet")]
    except psutil.AccessDenied:
        # macOS richiede root: si ripiega sulle connessioni per processo accessibili
        error = "accesso negato all'elenco globale: dati parziali (eseguire come root/amministratore)"
        for p in psutil.process_iter(["pid"]):
            try:
                getter = getattr(p, "net_connections", None) or p.connections
                raw.extend((p.pid, c) for c in getter(kind="inet"))
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
    for pid, c in raw:
        conns.append({
            "pid": pid,
            "type": "tcp" if c.type == socket.SOCK_STREAM else "udp",
            "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else None,
            "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else None,
            "remote_ip": c.raddr.ip if c.raddr else None,
            "status": c.status,
        })
    return conns, error


def _basename(path_or_name: str) -> str:
    return PurePath(path_or_name.replace("\\", "/")).name.lower()


def analyze(processes: List[Dict[str, Any]], connections: List[Dict[str, Any]]) -> List[Finding]:
    """Euristiche semplici e spiegabili: segnalano cosa guardare, non sentenziano."""
    findings: List[Finding] = []
    by_pid = {p["pid"]: p for p in processes}

    for p in processes:
        name = (p.get("name") or "").lower()
        exe = p.get("exe") or ""
        cmd = p.get("cmdline") or ""
        ev = {k: p.get(k) for k in ("pid", "ppid", "name", "exe", "cmdline", "username")}

        if exe.endswith(" (deleted)"):
            findings.append(Finding(MODULE, "high", f"Processo con eseguibile cancellato: {name}",
                                    "Su Linux indica spesso malware che si rimuove dal disco dopo l'avvio.", ev))
        norm_exe = exe.lower().replace("\\", "/")
        if any(m in norm_exe for m in TEMP_MARKERS):
            findings.append(Finding(MODULE, "medium", f"Processo avviato da cartella temporanea: {name}",
                                    f"Percorso: {exe}", ev))
        lcmd = cmd.lower()
        if name in ("powershell.exe", "pwsh.exe", "pwsh") and any(
                t in lcmd for t in (" -enc", " -encodedcommand", " -e ", "frombase64string", "downloadstring",
                                    "iex(", "iex (", "invoke-expression", "-w hidden", "-windowstyle hidden")):
            findings.append(Finding(MODULE, "high", "PowerShell con parametri tipici di attacco",
                                    "Comando codificato, download in memoria o finestra nascosta.", ev))
        if name in LOLBINS and any(t in lcmd for t in ("http://", "https://", "javascript:", "/i:", "scrobj")):
            findings.append(Finding(MODULE, "high", f"LOLBin con argomenti sospetti: {name}",
                                    "Binario di sistema usato per scaricare o eseguire codice.", ev))
        parent = by_pid.get(p.get("ppid"))
        if parent and (parent.get("name") or "").lower() in OFFICE and name in (
                SHELLS | LOLBINS | {"cmd.exe", "powershell.exe"}):
            findings.append(Finding(MODULE, "high", f"{parent.get('name')} ha avviato {name}",
                                    "Un'applicazione Office che lancia shell o LOLBin e' tipica delle macro malevole.",
                                    {**ev, "parent": parent.get("name")}))

    for c in connections:
        if c["status"] == "LISTEN" or not c.get("remote_ip"):
            continue
        proc = by_pid.get(c.get("pid")) or {}
        name = (proc.get("name") or "").lower()
        if name in SHELLS and is_public_ip(c["remote_ip"]):
            findings.append(Finding(MODULE, "high", f"Shell/interprete con connessione esterna: {name}",
                                    f"{c['laddr']} -> {c['raddr']} ({c['status']}). Possibile reverse shell.",
                                    {"connection": c, "cmdline": proc.get("cmdline")}))

    listening = sorted({c["laddr"] for c in connections if c["status"] == "LISTEN" and c.get("laddr")})
    if listening:
        findings.append(Finding(MODULE, "info", f"{len(listening)} porte in ascolto",
                                "Confrontare con i servizi attesi sull'host.", {"listening": listening}))
    return findings


def run_triage(hash_executables: bool = False) -> Tuple[Dict[str, Any], List[Finding]]:
    sysinfo = system_info()
    processes, denied = list_processes(hash_executables)
    connections, conn_error = list_connections()
    findings = analyze(processes, connections)
    if denied:
        findings.append(Finding(MODULE, "info", f"{denied} processi senza dettagli per permessi insufficienti",
                                "Rieseguire come root/amministratore per un triage completo."))
    if conn_error:
        findings.append(Finding(MODULE, "info", "Elenco connessioni incompleto", conn_error))
    data = {"system": sysinfo, "processes": processes, "connections": connections}
    return data, findings
