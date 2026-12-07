"""Analisi dei log di autenticazione Linux/macOS (auth.log, secure, journald esportato).

Rileva brute force SSH, accessi riusciti dopo una serie di fallimenti
(possibile brute force andato a segno), uso di sudo e creazione di utenti.
I log EVTX di Windows vengono invece analizzati con Chainsaw o Hayabusa
(vedi modulo integrations).
"""

from __future__ import annotations

import gzip
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Tuple

from ..core.findings import Finding, cite

MODULE = "logs_auth"

RX_FAILED = re.compile(
    r"Failed (?P<method>password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F.:]+)")
RX_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F.:]+)")
RX_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)")
RX_SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(?P<user>\S+) : (?P<rest>.*?COMMAND=(?P<cmd>.*))$")
RX_SUDO_FAIL = re.compile(r"sudo(?:\[\d+\])?:\s+(?P<user>\S+) : .*(?:incorrect password attempts|NOT in sudoers)")
RX_USERADD = re.compile(r"(?:useradd|adduser)(?:\[\d+\])?: new user: name=(?P<user>[^,\s]+)")
RX_GROUP = re.compile(r"(?:usermod|gpasswd)(?:\[\d+\])?: .*add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
RX_TS = re.compile(r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}|\d{4}-\d{2}-\d{2}T[\d:.]+(?:[+-]\d{2}:?\d{2}|Z)?)")

SUSPICIOUS_SUDO = re.compile(r"(/tmp/|/dev/shm/|base64|curl .*\|\s*sh|wget .*\|\s*sh|chmod \+s|/bin/(ba)?sh\s*$|"
                             r"\bvisudo\b|/etc/(shadow|sudoers))", re.IGNORECASE)
PRIV_GROUPS = {"sudo", "wheel", "admin", "root", "docker", "adm"}


def read_lines(paths: Iterable[Path]) -> Iterator[Tuple[str, str]]:
    for p in paths:
        p = Path(p)
        opener = gzip.open if p.suffix == ".gz" else open
        try:
            with opener(p, "rt", encoding="utf-8", errors="replace") as fh:  # type: ignore[operator]
                for line in fh:
                    yield str(p), line.rstrip("\n")
        except OSError:
            continue


def _ts(line: str) -> str:
    m = RX_TS.match(line)
    return m.group("ts") if m else ""


def analyze_auth(lines: Iterable[Tuple[str, str]], brute_threshold: int = 10) -> Tuple[Dict[str, Any], List[Finding]]:
    failed_by_ip: Counter = Counter()
    users_by_ip: Dict[str, set] = defaultdict(set)
    first_seen: Dict[str, str] = {}
    first_line: Dict[str, Tuple[str, str]] = {}
    accepted: List[Dict[str, Any]] = []
    sudo_cmds: List[Dict[str, Any]] = []
    sudo_fail: List[Dict[str, Any]] = []
    new_users: List[Dict[str, Any]] = []
    group_adds: List[Dict[str, Any]] = []
    invalid_by_ip: Counter = Counter()
    total = 0

    def _attempts(ip: str) -> int:
        return max(failed_by_ip.get(ip, 0), invalid_by_ip.get(ip, 0))

    for source, line in lines:
        total += 1
        # sshd scrive sia "Invalid user X from IP" sia "Failed password for invalid user X":
        # si contano separatamente e si usa il massimo, per non raddoppiare i tentativi.
        m = RX_FAILED.search(line)
        counter = failed_by_ip
        if not m:
            m = RX_INVALID.search(line)
            counter = invalid_by_ip
        if m:
            ip = m.group("ip")
            counter[ip] += 1
            users_by_ip[ip].add(m.group("user"))
            first_seen.setdefault(ip, _ts(line))
            first_line.setdefault(ip, (source, line))
            continue
        m = RX_ACCEPTED.search(line)
        if m:
            ip = m.group("ip")
            rec = {"ts": _ts(line), "user": m.group("user"), "ip": ip, "method": m.group("method"),
                   "failures_before": _attempts(ip), "source": source, "cite": cite(source, line)}
            accepted.append(rec)
            continue
        m = RX_SUDO.search(line)
        if m:
            sudo_cmds.append({"ts": _ts(line), "user": m.group("user"), "command": m.group("cmd").strip(),
                              "cite": cite(source, line)})
            continue
        m = RX_SUDO_FAIL.search(line)
        if m:
            sudo_fail.append({"ts": _ts(line), "user": m.group("user"), "line": line[-300:],
                              "cite": cite(source, line)})
            continue
        m = RX_USERADD.search(line)
        if m:
            new_users.append({"ts": _ts(line), "user": m.group("user"), "cite": cite(source, line)})
            continue
        m = RX_GROUP.search(line)
        if m:
            group_adds.append({"ts": _ts(line), "user": m.group("user"), "group": m.group("group"),
                               "cite": cite(source, line)})

    findings: List[Finding] = []
    attempts = Counter({ip: _attempts(ip) for ip in set(failed_by_ip) | set(invalid_by_ip)})
    for ip, n in attempts.most_common():
        if n >= brute_threshold:
            findings.append(Finding(MODULE, "medium", f"Possibile brute force SSH da {ip}",
                                    f"{n} tentativi falliti su {len(users_by_ip[ip])} utenti diversi.",
                                    {"ip": ip, "failures": n, "first_seen": first_seen.get(ip),
                                     "users": sorted(users_by_ip[ip])[:50],
                                     "cite": cite(*first_line[ip])}))
    for rec in accepted:
        if rec["failures_before"] >= brute_threshold:
            findings.append(Finding(MODULE, "critical", f"Accesso riuscito dopo brute force: {rec['user']} da {rec['ip']}",
                                    f"{rec['failures_before']} fallimenti precedenti dallo stesso IP, poi login "
                                    f"via {rec['method']}. Verificare subito l'account.", rec))
        elif rec["failures_before"] > 0:
            findings.append(Finding(MODULE, "low", f"Login riuscito dopo {rec['failures_before']} errori: {rec['user']}",
                                    f"Da {rec['ip']}: puo' essere un errore di digitazione.", rec))
        if rec["user"] == "root":
            findings.append(Finding(MODULE, "medium", f"Login SSH diretto come root da {rec['ip']}",
                                    "Buona pratica: PermitRootLogin no.", rec))
    for s in sudo_cmds:
        if SUSPICIOUS_SUDO.search(s["command"]):
            findings.append(Finding(MODULE, "high", f"Comando sudo sospetto di {s['user']}", s["command"], s))
    if sudo_fail:
        findings.append(Finding(MODULE, "medium", f"{len(sudo_fail)} tentativi sudo falliti o non autorizzati",
                                "Utenti che hanno provato ad elevare i privilegi senza riuscirci.",
                                {"events": sudo_fail[:50]}))
    for u in new_users:
        findings.append(Finding(MODULE, "medium", f"Creato nuovo utente: {u['user']}", f"Data: {u['ts']}", u))
    for g in group_adds:
        sev = "high" if g["group"] in PRIV_GROUPS else "low"
        findings.append(Finding(MODULE, sev, f"Utente {g['user']} aggiunto al gruppo {g['group']}",
                                f"Data: {g['ts']}", g))

    data = {
        "lines_analyzed": total,
        "failed_by_ip": dict(attempts.most_common(200)),
        "accepted_logins": accepted[-1000:],
        "sudo_commands": sudo_cmds[-1000:],
        "new_users": new_users,
        "group_changes": group_adds,
    }
    return data, findings


def default_auth_logs() -> List[Path]:
    candidates = []
    for pattern in ("auth.log*", "secure*"):
        candidates.extend(sorted(Path("/var/log").glob(pattern)))
    return [p for p in candidates if p.is_file()]
