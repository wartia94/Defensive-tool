"""Rilevamenti sugli eventi Windows letti con il parser EVTX nativo (nessuno strumento esterno).

Sono regole scritte a mano sugli ID evento piu' utili in una risposta a incidente: accessi,
privilegi, processi, servizi, attivita' pianificate, account, cancellazione dei log,
PowerShell, Sysmon e Microsoft Defender. Ogni rilevamento cita il primo record che lo motiva
(file + numero di record + ID evento) e `dtool verify` lo ricontrolla rileggendo il file.

Non sostituiscono un motore Sigma completo (Hayabusa, Chainsaw): coprono i casi frequenti
senza installare nulla e funzionano su qualsiasi piattaforma.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..core.evtx import EvtxEvent, EvtxStats, iter_events
from ..core.findings import Finding, cite_evtx, severity_rank

MODULE = "evtx_native"
MAX_FINDINGS = 300
SAMPLE_RECORDS = 20

# (regex, severita', titolo, tecnica MITRE ATT&CK)
CMD_RULES: List[Tuple[re.Pattern, str, str, str]] = [(re.compile(p, re.I), sev, title, tid) for p, sev, title, tid in [
    (r"powershell(?:\.exe)?\b.*\s-(?:e|ec|en|enc|enco\w*|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", "high",
     "PowerShell con comando codificato", "T1059.001"),
    (r"(?:iex|invoke-expression)\b.*(?:downloadstring|webclient|invoke-webrequest|\biwr\b)|downloadstring\(|"
     r"downloadfile\(|net\.webclient|frombase64string", "high", "PowerShell: scarica/esegue codice o decodifica base64",
     "T1105"),
    (r"certutil(?:\.exe)?\b.*-(?:urlcache|decode)", "high", "certutil usato per scaricare o decodificare", "T1105"),
    (r"bitsadmin(?:\.exe)?\b.*/transfer", "medium", "bitsadmin /transfer", "T1197"),
    (r"(?:mshta|regsvr32|rundll32)(?:\.exe)?\b.*(?:https?://|javascript:|scrobj\.dll)", "high",
     "Eseguibile di sistema usato per codice remoto/script", "T1218"),
    (r"vssadmin(?:\.exe)?\b.*delete\s+shadows|wmic\b.*shadowcopy.*delete|bcdedit\b.*(?:recoveryenabled\s+no|"
     r"bootstatuspolicy\s+ignoreallfailures)|wbadmin\b.*delete\s+(?:catalog|backup)", "critical",
     "Cancellazione dei backup/copie shadow (tipico del ransomware)", "T1490"),
    (r"mimikatz|sekurlsa|procdump\b.*lsass|comsvcs\.dll.*minidump|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)|"
     r"ntdsutil\b.*ifm", "critical", "Furto di credenziali (LSASS/SAM/NTDS)", "T1003"),
    (r"net1?\s+user\s+\S+\s+\S+\s+/add|net1?\s+localgroup\s+administrators?\s+\S+\s+/add", "high",
     "Creazione di utente o aggiunta agli amministratori da riga di comando", "T1136"),
    (r"set-mppreference\b.*-disable\w+\s+\$?true|add-mppreference\b.*exclusion|sc(?:\.exe)?\s+(?:stop|config)\s+"
     r"(?:windefend|sense)\b", "high", "Disattivazione o esclusioni di Microsoft Defender", "T1562.001"),
    (r"wevtutil(?:\.exe)?\s+cl\b|clear-eventlog", "high", "Cancellazione dei registri eventi da riga di comando",
     "T1070.001"),
    (r"schtasks(?:\.exe)?\b.*/create", "medium", "Creazione di attivita' pianificata", "T1053.005"),
    (r"auditpol(?:\.exe)?\s+/(?:clear|remove)\b|auditpol(?:\.exe)?\b.*/(?:success|failure):disable", "high",
     "Criteri di audit disattivati da riga di comando", "T1562.002"),
    (r"reg(?:\.exe)?\s+add\b.*\\currentversion\\run", "medium", "Persistenza in chiave Run", "T1547.001"),
    (r"whoami\s+/(?:all|priv|groups)|net\s+group\s+\"?domain admins|nltest\s+/domain_trusts", "low",
     "Ricognizione di utenti e domini", "T1087"),
]]

PRIV_GROUP_NAMES = ("administrators", "amministratori", "domain admins", "enterprise admins", "schema admins",
                    "account operators", "backup operators", "server operators", "remote desktop users",
                    "dnsadmins", "group policy creator owners")
SERVICE_ACCOUNTS = {"system", "local service", "network service", "anonymous logon"}
SUSPICIOUS_PATHS = re.compile(r"\\(?:temp|tmp|appdata|programdata|users\\public|downloads)\\|^cmd(?:\.exe)?\s|"
                              r"powershell|mshta|\\\\", re.I)
TEMP_PATHS = re.compile(r"\\(?:temp|tmp)\\|\\users\\public\\|\\programdata\\|\\downloads\\", re.I)
# Comportamenti normali di Windows, verificati su log puliti (NextronSystems/evtx-baseline). Si riconoscono dal
# percorso completo, non dal solo nome: lo stesso nome in un'altra cartella resta sospetto.
_SYS32 = r"[a-z]:\\windows\\system32\\"
_DEFENDER_PLATFORM = (r"[a-z]:\\programdata\\microsoft\\windows defender\\(?:platform\\[\d.\-]+\\(?:x86\\)?"
                      r"(?:msmpeng|nissrv|mpcmdrun|mpdefendercoreservice|configsecuritypolicy|mpcopyaccelerator)"
                      r"|scans\\mppayloaddata\\mpengine)\.exe")
OS_LSASS_READERS = re.compile(rf"^(?:{_SYS32}(?:wininit|csrss|services|lsm|smss)\.exe|[a-z]:\\windows\\sysmon(?:64)?\.exe"
                              rf"|{_DEFENDER_PLATFORM})$", re.I)
# cartelle in cui un eseguibile "non e' stato lasciato li' da un utente": installazioni di sistema e di programmi
TRUSTED_DIR = re.compile(r"^[a-z]:\\(?:windows\\(?:system32|syswow64|sysnative)\\|program files(?: \(x86\))?\\)", re.I)
DUMP_CALLTRACE = re.compile(r"dbgcore|dbghelp|comsvcs", re.I)
INSTALLER_DIRS = re.compile(r"\\(?:temp|tmp)\\|\\downloads\\", re.I)
SERVICING_TEMP = re.compile(r"\\temp\\\{?[0-9a-f-]{36}\}?\\dismhost\.exe$", re.I)
BENIGN_ACCOUNTS = {"wdagutilityaccount", "defaultuser0"}
OS_THREAD_SOURCES = re.compile(rf"^{_SYS32}csrss\.exe$", re.I)
OS_WINLOGON_TO_CSRSS = (re.compile(rf"^{_SYS32}winlogon\.exe$", re.I), re.compile(rf"^{_SYS32}csrss\.exe$", re.I))
DEFENDER_PROCESS = re.compile(rf"^{_DEFENDER_PLATFORM}$", re.I)
# servizi che il sistema o i suoi componenti installano di norma
BENIGN_SERVICE_PATH = re.compile(
    r"^(?:(?:\\systemroot\\|%systemroot%\\|[a-z]:\\windows\\)?system32\\drivers\\[^\\]+\.sys"
    r"|(?:%systemroot%\\|[a-z]:\\windows\\)system32\\svchost\.exe\s+-k\s+\S+(?:\s+-p)?(?:\s+-s\s+\S+)?"
    r"|\\systemroot\\system32\\drivers\\[^\\]+\.sys"
    r"|[a-z]:\\programdata\\microsoft\\windows defender\\definition updates\\[^\\]+(?:\\[^\\]+)?\\mpksl[0-9a-z]*\.sys)$",
    re.I)
PS_RULES = [(re.compile(p, re.I), sev, t) for p, sev, t in [
    (r"frombase64string|-enc(?:odedcommand)?\s|\[convert\]::", "high", "PowerShell: codice codificato in base64"),
    (r"downloadstring|downloadfile|invoke-webrequest|net\.webclient|\biwr\b|start-bitstransfer", "high",
     "PowerShell: download di contenuti"),
    (r"invoke-mimikatz|invoke-kerberoast|invoke-bloodhound|sharphound|amsiutils|amsiinitfailed|"
     r"virtualalloc|reflection\.assembly\]::load", "critical", "PowerShell: strumenti offensivi o bypass AMSI"),
    (r"set-mppreference.*disable|add-mppreference.*exclusion", "high", "PowerShell: modifica di Defender"),
]]
LSASS_ACCESS = {"0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff", "0x1f3fff", "0x1f1fff", "0x1f0fff"}
SHELL_IMAGES = ("powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "mshta.exe", "regsvr32.exe", "wscript.exe",
                "cscript.exe")


MAX_PROCESS_RECORDS = 5000


def _base(path: str) -> str:
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()


def _hex_or_int(value: str) -> str:
    try:
        return str(int(value, 0))
    except (TypeError, ValueError):
        return value or ""


def process_record(ev: EvtxEvent) -> Optional[Dict[str, Any]]:
    """Creazione di processo (Security 4688 o Sysmon 1) in forma neutra, per ricostruire l'albero dei processi."""
    d, ch = ev.data, ev.channel.lower()
    if ev.event_id == 4688 and ch == "security":
        image, parent = d.get("NewProcessName", ""), d.get("ParentProcessName", "")
        pid, ppid = _hex_or_int(d.get("NewProcessId", "")), _hex_or_int(d.get("ProcessId", ""))
        key, parent_key = (f"pid:{pid}" if pid else ""), (f"pid:{ppid}" if ppid else "")
    elif ev.event_id == 1 and "sysmon" in ch:
        image, parent = d.get("Image", ""), d.get("ParentImage", "")
        key, parent_key = d.get("ProcessGuid", ""), d.get("ParentProcessGuid", "")
        pid, ppid = d.get("ProcessId", ""), d.get("ParentProcessId", "")
    else:
        return None
    if not image:
        return None
    return {"key": key, "parent_key": parent_key, "name": _base(image), "image": image,
            "parent_name": _base(parent) if parent else "", "parent_image": parent, "pid": pid, "ppid": ppid,
            "cmd": " ".join(d.get("CommandLine", "").split())[:300], "ts": ev.timestamp, "record": ev.record_id,
            "computer": ev.computer.lower(), "event_id": ev.event_id}


class Hit:
    __slots__ = ("key", "group", "severity", "title", "detail", "mitre", "event")

    def __init__(self, key: str, group: str, severity: str, title: str, detail: str, mitre: str, event: EvtxEvent):
        self.key, self.group, self.severity, self.title = key, group, severity, title
        self.detail, self.mitre, self.event = detail, mitre, event


def _ip(value: str) -> Optional[ipaddress.IPv4Address]:
    value = (value or "").strip()
    if value in ("", "-", "::1", "127.0.0.1"):
        return None
    try:
        return ipaddress.ip_address(value.replace("::ffff:", ""))  # type: ignore[return-value]
    except ValueError:
        return None


def _public(value: str) -> bool:
    ip = _ip(value)
    return bool(ip) and ip.is_global  # esclude privati, loopback, link-local e range di documentazione


def _short(text: str, n: int = 160) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[:n - 1] + "…"


def _cmd_hits(ev: EvtxEvent, cmd: str, label: str) -> List[Hit]:
    hits = []
    for rx, sev, title, mitre in CMD_RULES:
        if rx.search(cmd):
            if mitre == "T1053.005" and sev == "medium":
                tr = re.search(r"/tr\s+(?:\\?\"|')?([a-z]:\\[^\"']+)", cmd, re.I)
                if tr and TRUSTED_DIR.match(tr.group(1)) and not SUSPICIOUS_PATHS.search(tr.group(1)):
                    sev = "low"
            hits.append(Hit(f"cmd:{mitre}:{title}", "", sev, title, f"{label}: {_short(cmd)}", mitre, ev))
    return hits


def _is_machine(user: str) -> bool:
    u = (user or "").lower()
    return u.endswith("$") or u in SERVICE_ACCOUNTS or u.startswith(("dwm-", "umfd-")) or u in ("", "-")


def evaluate_event(ev: EvtxEvent) -> List[Hit]:
    """Regole su un singolo evento."""
    d, eid, ch = ev.data, ev.event_id, ev.channel.lower()
    prov = ev.provider.lower()
    hits: List[Hit] = []
    sec = ch == "security" or "security-auditing" in prov

    if sec and eid == 1102:
        who = d.get("SubjectUserName", "?")
        hits.append(Hit("log_cleared", "security", "high", "Registro Security cancellato",
                        f"Cancellato da {d.get('SubjectDomainName', '')}\\{who}", "T1070.001", ev))
    elif eid == 104 and "eventlog" in prov:
        hits.append(Hit("log_cleared", ev.channel, "high", f"Registro '{ev.channel}' cancellato",
                        f"Cancellato da {d.get('SubjectDomainName', '')}\\{d.get('SubjectUserName', '?')}",
                        "T1070.001", ev))
    elif sec and eid == 4719:
        hits.append(Hit("audit_policy", "", "low" if d.get("SubjectUserName", "").endswith("$") else "high",
                        "Criteri di audit modificati",
                        f"{d.get('SubjectUserName', '?')} ha cambiato {d.get('SubcategoryGuid', d.get('CategoryId', ''))}",
                        "T1562.002", ev))
    elif sec and eid == 4688:
        cmd, who = d.get("CommandLine", ""), d.get("SubjectUserName", "?")
        if cmd:
            hits += _cmd_hits(ev, cmd, f"Processo creato da {who}")
    elif sec and eid in (4697,) or (eid == 7045 and "service control manager" in prov):
        name = d.get("ServiceName", "?")
        path = d.get("ServiceFileName") or d.get("ImagePath", "")
        clean = (path or "").strip().strip('"')
        if BENIGN_SERVICE_PATH.match(clean):
            sev = "low"
        else:
            sev = "high" if SUSPICIOUS_PATHS.search(path or "") else "medium"
        hits.append(Hit("service_install", name, sev, f"Nuovo servizio installato: {name}",
                        f"Percorso: {_short(path)}", "T1543.003", ev))
    elif sec and eid in (4698, 4702):
        task = d.get("TaskName", "?")
        content = d.get("TaskContent", "")
        sev = "high" if SUSPICIOUS_PATHS.search(content) else "medium"
        cmds = re.findall(r"<Command>\s*\"?(.*?)\"?\s*</Command>", content, re.S)
        if sev == "medium" and cmds and all(TRUSTED_DIR.match(c.strip()) for c in cmds):
            sev = "low"
        hits.append(Hit("task_create", task, sev, f"Attivita' pianificata {'creata' if eid == 4698 else 'modificata'}: {task}",
                        f"Da {d.get('SubjectUserName', '?')}", "T1053.005", ev))
    elif sec and eid == 4720:
        hits.append(Hit("account_create", d.get("TargetUserName", ""),
                        "low" if d.get("TargetUserName", "").lower() in BENIGN_ACCOUNTS else "medium",
                        f"Account creato: {d.get('TargetUserName', '?')}",
                        f"Creato da {d.get('SubjectUserName', '?')}", "T1136", ev))
    elif sec and eid in (4728, 4732, 4756):
        group = d.get("TargetUserName", "")
        if any(g in group.lower() for g in PRIV_GROUP_NAMES):
            hits.append(Hit("priv_group", group, "high", f"Membro aggiunto al gruppo privilegiato '{group}'",
                            f"Membro {d.get('MemberSid') or d.get('MemberName', '?')}, aggiunto da "
                            f"{d.get('SubjectUserName', '?')}", "T1098", ev))
    elif sec and eid == 4740:
        hits.append(Hit("lockout", d.get("TargetUserName", ""), "medium",
                        f"Account bloccato: {d.get('TargetUserName', '?')}",
                        f"Origine {d.get('TargetDomainName', '?')}", "T1110", ev))
    elif sec and eid == 4672:
        user = d.get("SubjectUserName", "")
        if not _is_machine(user):
            hits.append(Hit("special_priv", user, "low", f"Accesso con privilegi speciali: {user}",
                            f"Privilegi: {_short(d.get('PrivilegeList', ''), 100)}", "T1078", ev))
    elif sec and eid == 4624:
        ltype, ip = d.get("LogonType", ""), d.get("IpAddress", "")
        if ltype in ("3", "10") and _public(ip):
            hits.append(Hit("external_logon", ip, "medium" if ltype == "3" else "high",
                            f"Accesso {'RDP' if ltype == '10' else 'di rete'} da IP pubblico {ip}",
                            f"Utente {d.get('TargetDomainName', '')}\\{d.get('TargetUserName', '?')}", "T1133", ev))
    elif "powershell" in ch and eid == 4104:
        script = d.get("ScriptBlockText", "")
        for rx, sev, title in PS_RULES:
            if rx.search(script):
                hits.append(Hit(f"ps:{title}", "", sev, title, _short(script), "T1059.001", ev))
    elif "sysmon" in ch:
        hits += _sysmon(ev)
    elif "defender" in ch or "windows defender" in prov:
        hits += _defender(ev)
    return hits


def _normal_remote_thread(source: str, target: str) -> bool:
    """csrss.exe crea thread nei processi che avvia; winlogon.exe fa lo stesso con csrss.exe."""
    source, target = source.strip(), target.strip()
    return bool(OS_THREAD_SOURCES.match(source) or
                (OS_WINLOGON_TO_CSRSS[0].match(source) and OS_WINLOGON_TO_CSRSS[1].match(target)))


def _sysmon(ev: EvtxEvent) -> List[Hit]:
    d, eid = ev.data, ev.event_id
    hits: List[Hit] = []
    if eid == 1:
        cmd, image = d.get("CommandLine", ""), d.get("Image", "")
        parent = d.get("ParentImage", "").replace("\\", "/").rsplit("/", 1)[-1]
        hits += _cmd_hits(ev, cmd, f"Sysmon, processo figlio di {parent or '?'}")
        if TEMP_PATHS.search(image) and not DEFENDER_PROCESS.match(image) and not SERVICING_TEMP.search(image):
            # gli installer girano da Temp/Downloads: da solo e' un indizio debole; Public e ProgramData restano medium
            sev = "low" if INSTALLER_DIRS.search(image) and not re.search(r"\\users\\public\\|\\programdata\\", image, re.I) else "medium"
            hits.append(Hit("proc_temp", image, sev, "Processo eseguito da percorso sospetto",
                            _short(image), "T1204", ev))
    elif eid == 3:
        image = d.get("Image", "").replace("\\", "/").rsplit("/", 1)[-1].lower()
        if image in SHELL_IMAGES and d.get("Initiated", "true").lower() == "true" and _public(d.get("DestinationIp", "")):
            hits.append(Hit("shell_net", image, "medium", f"{image} apre una connessione verso Internet",
                            f"{d.get('DestinationIp')}:{d.get('DestinationPort')}", "T1071", ev))
    elif eid == 8 and not _normal_remote_thread(d.get("SourceImage", ""), d.get("TargetImage", "")):
        src = d.get("SourceImage", "").strip()
        # sorgente di sistema/installata o non risolta da Sysmon: quasi sempre normale; da cartelle utente e' un allarme
        quiet = src.lower() == "<unknown process>" or TRUSTED_DIR.match(src) or DEFENDER_PROCESS.match(src)
        hits.append(Hit("remote_thread", d.get("TargetImage", ""), "low" if quiet else "high",
                        "CreateRemoteThread (iniezione di codice)",
                        f"{_short(d.get('SourceImage', '?'), 80)} -> {_short(d.get('TargetImage', '?'), 80)}",
                        "T1055", ev))
    elif eid == 10:
        target = d.get("TargetImage", "").lower()
        src = d.get("SourceImage", "").strip()
        if (target.endswith("\\lsass.exe") and d.get("GrantedAccess", "").lower() in LSASS_ACCESS
                and not OS_LSASS_READERS.match(src)):
            # aggiornatori e installer in Program Files/System32 leggono LSASS di continuo; con una DLL di dump nella
            # CallTrace o da una cartella qualsiasi diversa e' un furto di credenziali probabile
            trusted = TRUSTED_DIR.match(src) and not DUMP_CALLTRACE.search(d.get("CallTrace", ""))
            hits.append(Hit("lsass_access", d.get("SourceImage", ""), "low" if trusted else "critical",
                            "Accesso alla memoria di LSASS",
                            f"{_short(d.get('SourceImage', '?'), 100)} (accesso {d.get('GrantedAccess')})",
                            "T1003.001", ev))
    elif eid == 11:
        tf = d.get("TargetFilename", "")
        if re.search(r"\\startup\\.*\.(?:exe|dll|bat|ps1|vbs|lnk)$", tf, re.I):
            hits.append(Hit("startup_file", tf, "medium", "File creato nella cartella Startup", _short(tf), "T1547.001", ev))
    return hits


def _defender(ev: EvtxEvent) -> List[Hit]:
    d, eid = ev.data, ev.event_id
    if eid in (1116, 1117):
        name = d.get("Threat Name") or d.get("ThreatName", "?")
        state = "bloccata/rimossa" if eid == 1117 else "rilevata"
        return [Hit("defender_detect", name, "high", f"Defender: minaccia {state}: {name}",
                    f"Percorso: {_short(d.get('Path', ''))}", "T1204", ev)]
    if eid == 5001:
        return [Hit("defender_off", "", "high", "Protezione in tempo reale di Defender disattivata", "", "T1562.001", ev)]
    if eid == 5007 and re.search(r"\\exclusions\\", " ".join(d.values()), re.I):
        return [Hit("defender_cfg", "", "medium", "Modifica alle esclusioni di Defender",
                    _short(" ".join(v for v in d.values() if v)), "T1562.001", ev)]
    return []


class _Aggregates:
    """Regole che richiedono di mettere in relazione piu' eventi."""

    def __init__(self, threshold: int) -> None:
        self.threshold = threshold
        self.failed: Dict[str, List[EvtxEvent]] = defaultdict(list)
        self.success: Dict[str, List[EvtxEvent]] = defaultdict(list)
        self.kerb: Dict[str, List[EvtxEvent]] = defaultdict(list)
        self.extra: Dict[Tuple[str, str], List[EvtxEvent]] = {}

    def feed(self, ev: EvtxEvent) -> None:
        d, eid = ev.data, ev.event_id
        if ev.channel.lower() != "security":
            return
        if eid == 4625:
            key = d.get("IpAddress", "").strip()
            if key in ("", "-"):
                key = "ws:" + (d.get("WorkstationName") or "?")
            self.failed[key].append(ev)
        elif eid == 4624 and d.get("LogonType") in ("2", "3", "7", "10"):
            key = d.get("IpAddress", "").strip()
            if key not in ("", "-"):
                self.success[key].append(ev)
        elif eid == 4769 and d.get("TicketEncryptionType", "").lower() in ("0x17", "0x18"):
            svc = d.get("ServiceName", "")
            if svc and not svc.endswith("$") and svc.lower() != "krbtgt":
                self.kerb[d.get("TargetUserName", "?")].append(ev)

    def hits(self) -> List[Hit]:
        out: List[Hit] = []
        for key, evs in self.failed.items():
            if len(evs) < self.threshold:
                continue
            users = {e.data.get("TargetUserName", "") for e in evs}
            spray = len(users) >= 5
            first = evs[0]
            ok = [s for s in self.success.get(key, []) if s.timestamp >= first.timestamp]
            sev = "critical" if ok else "high"
            title = f"{'Password spraying' if spray else 'Brute force'} da {key}: {len(evs)} accessi falliti"
            detail = f"{len(users)} utenti presi di mira ({', '.join(sorted(u for u in users if u)[:5])})"
            if ok:
                title += " seguiti da un accesso riuscito"
                detail += f"; accesso riuscito come {ok[0].data.get('TargetUserName', '?')} (record {ok[0].record_id})"
            out.append(Hit("bruteforce", key, sev, title, detail, "T1110", first))
            self.extra[("bruteforce", key)] = evs
        for user, evs in self.kerb.items():
            services = {e.data.get("ServiceName") for e in evs}
            if len(services) >= 5:
                out.append(Hit("kerberoast", user, "high",
                               f"Possibile Kerberoasting: {user} ha richiesto {len(services)} ticket RC4",
                               f"Servizi: {', '.join(sorted(s for s in services if s)[:5])}", "T1558.003", evs[0]))
                self.extra[("kerberoast", user)] = evs
        return out


def analyze(path: Path, bruteforce_threshold: int = 10) -> Tuple[Dict[str, Any], List[Finding]]:
    path = Path(path).resolve()
    stats = EvtxStats()
    agg = _Aggregates(bruteforce_threshold)
    groups: Dict[Tuple[str, str], List[Hit]] = defaultdict(list)
    event_counts: Dict[int, int] = defaultdict(int)
    first_ts = last_ts = ""
    processes: List[Dict[str, Any]] = []
    for ev in iter_events(path, stats):
        event_counts[ev.event_id] += 1
        if len(processes) < MAX_PROCESS_RECORDS:
            proc = process_record(ev)
            if proc:
                processes.append(proc)
        if ev.timestamp:
            first_ts = ev.timestamp if not first_ts or ev.timestamp < first_ts else first_ts
            last_ts = ev.timestamp if ev.timestamp > last_ts else last_ts
        agg.feed(ev)
        for h in evaluate_event(ev):
            groups[(h.key, h.group)].append(h)

    findings: List[Finding] = []
    for (key, group), hits in groups.items():
        top = max(hits, key=lambda h: severity_rank(h.severity))
        first = hits[0]
        records = [h.event.record_id for h in hits[:SAMPLE_RECORDS]]
        detail = first.detail if len(hits) == 1 else f"{len(hits)} occorrenze; la prima: {first.detail}"
        findings.append(Finding(MODULE, top.severity, top.title, detail, {
            "event_id": first.event.event_id, "count": len(hits), "records": records, "mitre": first.mitre,
            "first": first.event.timestamp, "last": hits[-1].event.timestamp, "computer": first.event.computer,
            "cite": cite_evtx(path, first.event.record_id, first.event.event_id)}))
    for h in agg.hits():
        evs = agg.extra.get((h.key, h.group), [h.event])
        findings.append(Finding(MODULE, h.severity, h.title, h.detail, {
            "event_id": h.event.event_id, "count": len(evs), "records": [e.record_id for e in evs[:SAMPLE_RECORDS]],
            "mitre": h.mitre, "first": evs[0].timestamp, "last": evs[-1].timestamp, "computer": h.event.computer,
            "ip": h.group if h.key == "bruteforce" else "", "user": h.group if h.key == "kerberoast" else "",
            "cite": cite_evtx(path, h.event.record_id, h.event.event_id)}))
    findings.sort(key=lambda f: -severity_rank(f.severity))
    truncated = max(0, len(findings) - MAX_FINDINGS)
    findings = findings[:MAX_FINDINGS]
    if truncated:
        findings.append(Finding(MODULE, "info", f"{truncated} rilevamenti meno gravi omessi",
                                f"Limite di {MAX_FINDINGS} rilevamenti per file."))
    if stats.bad_records or stats.bad_chunks:
        findings.append(Finding(MODULE, "low", "File EVTX con parti illeggibili",
                                f"{stats.bad_records} record e {stats.bad_chunks} chunk non decodificati: "
                                "il file potrebbe essere danneggiato o manomesso."))
    data = {"file": str(path), "records": stats.records, "chunks": stats.chunks, "bad_records": stats.bad_records,
            "bad_chunks": stats.bad_chunks, "first_event": first_ts, "last_event": last_ts,
            "top_event_ids": sorted(event_counts.items(), key=lambda kv: -kv[1])[:15], "processes": processes}
    return data, findings


def collect_files(path: Path) -> List[Path]:
    p = Path(path)
    if p.is_file():
        return [p]
    if p.is_dir():
        return sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() == ".evtx")
    raise FileNotFoundError(f"percorso EVTX inesistente: {path}")
