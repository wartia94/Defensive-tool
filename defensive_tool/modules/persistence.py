"""Enumerazione dei meccanismi di persistenza su Linux, macOS e Windows.

Legge soltanto: cron, unita' systemd, profili di shell, chiavi SSH,
ld.so.preload, LaunchAgents/Daemons, chiavi Run del registro, cartelle
Esecuzione automatica, attivita' pianificate e servizi.
"""

from __future__ import annotations

import glob
import os
import platform
import plistlib
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..core.findings import Finding, cite, severity_rank
from .hashing import hash_file

MODULE = "persistence"
MAX_READ = 256 * 1024

SUSPICIOUS_PATTERNS: List[Tuple[str, str, str]] = [
    (r"(curl|wget)[^|\n]*\|\s*(ba|z|da)?sh", "download eseguito direttamente da una shell", "high"),
    (r"/dev/tcp/", "redirect su /dev/tcp (reverse shell bash)", "high"),
    (r"\bnc(at)?\b[^\n]*\s-(e|c)\s", "netcat con esecuzione di comandi", "high"),
    (r"base64\s+(-d|--decode)", "payload decodificato da base64", "high"),
    (r"python[0-9.]*\s+-c\s+[\"'][^\"']*socket", "one-liner Python con socket", "high"),
    (r"-enc(odedcommand)?\s+[a-z0-9+/=]{20,}", "PowerShell con comando codificato", "high"),
    (r"frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b",
     "PowerShell download/esecuzione in memoria", "high"),
    (r"(mshta|regsvr32|rundll32|certutil|bitsadmin)(\.exe)?[^\n]*(https?:|javascript:|/i:|-urlcache)",
     "LOLBin usato per scaricare o eseguire codice", "high"),
    (r"^\s*Exec(Start|StartPre|StartPost|Reload)=[-@:+!]*(/tmp|/var/tmp|/dev/shm)/",
     "unita' systemd che esegue un file da cartella temporanea", "high"),
    (r"^\s*(@\w+|[\d*/,-]+(\s+[\d*/,-]+){4})\s+(\S+\s+)?\S*(/tmp|/var/tmp|/dev/shm)/",
     "job cron che esegue da cartella temporanea", "high"),
    # negli script di sistema /tmp compare spesso in modo legittimo: segnale debole
    (r"(^|[\s\"'=])(/tmp|/var/tmp|/dev/shm)/(?!\.(x11|ice|font|xim|test)-unix)",
     "riferimento a una cartella temporanea", "low"),
    (r"\\appdata\\local\\temp\\|\\users\\public\\|\\windows\\temp\\",
     "eseguibile in cartella temporanea o pubblica", "medium"),
]
_COMPILED = [(re.compile(p, re.IGNORECASE | re.MULTILINE), why, sev) for p, why, sev in SUSPICIOUS_PATTERNS]


def suspicious_reasons(text: str) -> List[Tuple[str, str]]:
    """Restituisce (motivo, severita') per ogni schema sospetto trovato nel testo."""
    return [(why, sev) for rx, why, sev in _COMPILED if rx.search(text or "")]


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def _read_text(path: Path) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            return fh.read(MAX_READ).decode("utf-8", errors="replace")
    except OSError:
        return None


def _file_entry(category: str, path: Path, content: Optional[str] = None) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"category": category, "location": str(path)}
    try:
        st = path.stat()
        entry["mtime_utc"] = _iso(st.st_mtime)
        entry["size"] = st.st_size
        entry["sha256"] = hash_file(path, ("sha256",))["sha256"]
    except OSError as exc:
        entry["error"] = str(exc)
    if content is None:
        content = _read_text(path)
    if content is not None:
        lines = [ln for ln in content.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        entry["active_lines"] = lines[:200]
    return entry


def _is_file(path: Path) -> bool:
    """is_file() che non solleva eccezioni sulle home di altri utenti senza permessi."""
    try:
        return path.is_file()
    except OSError:
        return False


def _is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _expand(patterns: Iterable[str]) -> List[Path]:
    out: List[Path] = []
    for pat in patterns:
        for p in glob.glob(os.path.expandvars(pat), recursive=True):
            path = Path(p)
            if _is_file(path):
                out.append(path)
    return sorted(set(out))


def _home_dirs() -> List[Path]:
    homes = [Path.home()]
    for base in ("/home/*", "/Users/*", "/root", "C:/Users/*"):
        homes.extend(Path(p) for p in glob.glob(base) if _is_dir(Path(p)))
    return sorted(set(homes))


# --- Linux ----------------------------------------------------------------
def collect_linux() -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    cron = ["/etc/crontab", "/etc/anacrontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*",
            "/etc/cron.weekly/*", "/etc/cron.monthly/*", "/var/spool/cron/**/*"]
    for p in _expand(cron):
        entries.append(_file_entry("cron", p))
    systemd = ["/etc/systemd/system/**/*.service", "/etc/systemd/system/**/*.timer",
               "/etc/systemd/user/**/*.service"]
    for h in _home_dirs():
        systemd.append(str(h / ".config/systemd/user/**/*.service"))
    for p in _expand(systemd):
        if p.is_symlink():  # i link in *.wants puntano a unita' gia' elencate
            continue
        entries.append(_file_entry("systemd", p))
    for p in _expand(["/etc/rc.local", "/etc/init.d/*", "/etc/profile", "/etc/profile.d/*",
                      "/etc/bash.bashrc", "/etc/sudoers.d/*"]):
        entries.append(_file_entry("boot/profile", p))
    for h in _home_dirs():
        for name in (".bashrc", ".bash_profile", ".profile", ".zshrc", ".bash_logout"):
            p = h / name
            if _is_file(p):
                entries.append(_file_entry("shell_profile", p))
    entries.extend(_ssh_keys())
    preload = Path("/etc/ld.so.preload")
    if _is_file(preload):
        entries.append(_file_entry("ld_preload", preload))
    return entries


def _ssh_keys() -> List[Dict[str, Any]]:
    entries = []
    for h in _home_dirs():
        for name in ("authorized_keys", "authorized_keys2"):
            p = h / ".ssh" / name
            if _is_file(p):
                entries.append(_file_entry("ssh_authorized_keys", p))
    return entries


# --- macOS ----------------------------------------------------------------
def collect_macos() -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    dirs = ["/Library/LaunchAgents/*.plist", "/Library/LaunchDaemons/*.plist"]
    for h in _home_dirs():
        dirs.append(str(h / "Library/LaunchAgents/*.plist"))
    for p in _expand(dirs):
        entry = _file_entry("launchd", p, content="")
        entry.pop("active_lines", None)
        try:
            with open(p, "rb") as fh:
                pl = plistlib.load(fh)
            args = pl.get("ProgramArguments") or ([pl["Program"]] if pl.get("Program") else [])
            entry.update(label=pl.get("Label"), program=" ".join(map(str, args)),
                         run_at_load=pl.get("RunAtLoad"), keep_alive=pl.get("KeepAlive"))
        except Exception as exc:
            entry["parse_error"] = str(exc)
        entries.append(entry)
    for p in _expand(["/usr/lib/cron/tabs/*", "/etc/periodic/**/*", "/etc/crontab"]):
        entries.append(_file_entry("cron", p))
    for h in _home_dirs():
        for name in (".zshrc", ".zprofile", ".bash_profile", ".bashrc", ".profile"):
            p = h / name
            if _is_file(p):
                entries.append(_file_entry("shell_profile", p))
    entries.extend(_ssh_keys())
    return entries


# --- Windows --------------------------------------------------------------
RUN_KEYS = [
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
]
WINLOGON = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
WINLOGON_DEFAULTS = {"shell": "explorer.exe", "userinit": "c:\\windows\\system32\\userinit.exe,"}


def collect_windows() -> List[Dict[str, Any]]:  # pragma: no cover - eseguito solo su Windows
    import winreg  # type: ignore

    entries: List[Dict[str, Any]] = []
    hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
    for hive_name, hive in hives.items():
        for key in RUN_KEYS:
            try:
                with winreg.OpenKey(hive, key) as k:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        entries.append({"category": "registry_run", "location": f"{hive_name}\\{key}",
                                        "name": name, "program": str(value)})
                        i += 1
            except OSError:
                continue
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, WINLOGON) as k:
            for name in ("Shell", "Userinit"):
                try:
                    value, _ = winreg.QueryValueEx(k, name)
                except OSError:
                    continue
                entries.append({"category": "winlogon", "location": f"HKLM\\{WINLOGON}", "name": name,
                                "program": str(value),
                                "non_default": str(value).strip().lower() != WINLOGON_DEFAULTS[name.lower()]})
    except OSError:
        pass

    startup = [r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp\*"]
    for h in _home_dirs():
        startup.append(str(h / "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/*"))
    for p in _expand(startup):
        entries.append(_file_entry("startup_folder", p, content=""))

    tasks_root = Path(os.path.expandvars(r"%SystemRoot%\System32\Tasks"))
    for p in _expand([str(tasks_root / "**" / "*")]):
        entries.append(_parse_task(p, tasks_root))

    try:
        import psutil

        for svc in psutil.win_service_iter():
            try:
                info = svc.as_dict()
            except Exception:
                continue
            entries.append({"category": "service", "location": info.get("name"),
                            "name": info.get("display_name"), "program": info.get("binpath"),
                            "start_type": info.get("start_type"), "username": info.get("username")})
    except Exception:
        pass
    return entries


def _parse_task(path: Path, root: Path) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"category": "scheduled_task", "location": str(path),
                             "name": "\\" + str(path.relative_to(root)) if root in path.parents else path.name}
    try:
        tree = ET.parse(path)
        commands = []
        for el in tree.iter():
            if el.tag.endswith("Exec"):
                cmd = next((c.text for c in el if c.tag.endswith("Command")), "") or ""
                args = next((c.text for c in el if c.tag.endswith("Arguments")), "") or ""
                commands.append(f"{cmd} {args}".strip())
            elif el.tag.endswith("Author") and el.text:
                entry["author"] = el.text
        entry["program"] = " && ".join(commands)
        entry["mtime_utc"] = _iso(path.stat().st_mtime)
    except (ET.ParseError, OSError) as exc:
        entry["parse_error"] = str(exc)
    return entry


# --- analisi --------------------------------------------------------------
def _with_cite(entry: Dict[str, Any], only_suspicious: bool = True) -> Dict[str, Any]:
    """Evidenza con la citazione della riga del file che ha fatto scattare la regola."""
    for line in entry.get("active_lines") or []:
        if not only_suspicious or suspicious_reasons(line):
            return {**entry, "cite": cite(entry["location"], line)}
    return entry


def analyze(entries: List[Dict[str, Any]], recent_days: int = 7) -> List[Finding]:
    findings: List[Finding] = []
    cutoff = time.time() - recent_days * 86400
    for e in entries:
        text = "\n".join([e.get("program") or ""] + list(e.get("active_lines") or []))
        reasons = suspicious_reasons(text)
        label = e.get("name") or e.get("label") or e.get("location")
        if reasons:
            sev = max((r[1] for r in reasons), key=severity_rank)
            findings.append(Finding(MODULE, sev, f"Persistenza sospetta ({e['category']}): {label}",
                                    "; ".join(r[0] for r in reasons), _with_cite(e)))
        if e["category"] == "ld_preload" and e.get("active_lines"):
            findings.append(Finding(MODULE, "high", "/etc/ld.so.preload non vuoto",
                                    "Tecnica comune dei rootkit userland: ogni processo carica queste librerie.",
                                    _with_cite(e, only_suspicious=False)))
        if e["category"] == "winlogon" and e.get("non_default"):
            findings.append(Finding(MODULE, "high", f"Valore Winlogon {e['name']} modificato",
                                    f"Valore attuale: {e.get('program')}", e))
        mtime = e.get("mtime_utc")
        if mtime and not reasons:
            try:
                ts = datetime.fromisoformat(mtime).timestamp()
            except ValueError:
                ts = 0
            if ts >= cutoff and e["category"] not in ("shell_profile",):
                findings.append(Finding(MODULE, "low", f"Persistenza modificata negli ultimi {recent_days} giorni",
                                        f"{e['category']}: {e.get('location')}", e))
    keys = [e for e in entries if e["category"] == "ssh_authorized_keys"]
    total_keys = sum(len(e.get("active_lines") or []) for e in keys)
    if total_keys:
        findings.append(Finding(MODULE, "info", f"{total_keys} chiavi SSH autorizzate",
                                "Verificare che ogni chiave appartenga a una persona o a un sistema noto.",
                                {"files": [e["location"] for e in keys]}))
    return findings


def run_persistence(recent_days: int = 7) -> Tuple[Dict[str, Any], List[Finding]]:
    system = platform.system()
    if system == "Linux":
        entries = collect_linux()
    elif system == "Darwin":
        entries = collect_macos()
    elif system == "Windows":
        entries = collect_windows()
    else:
        entries = []
    return {"os": system, "entries": entries}, analyze(entries, recent_days)
