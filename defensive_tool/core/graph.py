"""Grafo del caso: correlazione fra gli artefatti prodotti da moduli diversi.

Ogni rilevamento cita entita' (IP, utenti, host, file, hash, domini...). Il grafo le unisce:
un'entita' che compare in piu' moduli (per esempio lo stesso IP nel brute force SSH, in una
connessione del triage e negli eventi EVTX) e' molto piu' interessante di tre rilevamenti
isolati. Le correlazioni diventano rilevamenti a loro volta (modulo "correlate") e il grafo
si salva come `reports/graph.json` e come pagina `reports/graph.html` autonoma (nessuna
risorsa esterna: si apre anche su una macchina isolata).

I dati dei log sono controllati dall'attaccante: nella pagina HTML ogni testo viene inserito
con textContent e i dati JSON incorporati sono neutralizzati contro la chiusura dello <script>.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from collections import defaultdict
from itertools import combinations
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .case import Case, utc_now
from .findings import SEVERITIES, Finding, severity_rank

MODULE = "correlate"
MAX_NODES = 300
MAX_ENTITIES_PER_FINDING = 12
MAX_CLIQUE = 6
IGNORED_USERS = {"", "-", "system", "local service", "network service", "anonymous logon", "n/a", "?",
                 "nt authority\\system"}
# parole comuni che negli oggetti dei rilevamenti seguono "Utente" ("Utente creato", "Utente aggiunto al gruppo ...")
IGNORED_USER_WORDS = {"creato", "creata", "aggiunto", "aggiunta", "rimosso", "rimossa", "eliminato", "eliminata",
                      "disabilitato", "abilitato", "modificato", "bloccato", "sbloccato", "sconosciuto", "nuovo",
                      "esistente", "locale", "di", "con", "che", "ha", "non", "senza", "privilegiato", "amministratore"}
# i tipi per cui una presenza in piu' moduli ha valore di correlazione
CORRELATED_TYPES = {"ip", "user", "hash", "domain", "url", "email", "file"}

MAX_ANCESTORS = 6
MAX_CHILDREN_PER_PARENT = 8
SEQUENCE_WINDOW = dt.timedelta(hours=24)
MIN_SEQUENCE_PHASES = 3
TS_KEYS = ("first", "first_seen", "ts", "timestamp", "time", "utc_time", "last")
# fasi ATT&CK in ordine tipico di una intrusione ("stealth" e' il nome recente di defense-evasion)
TACTIC_ORDER = ["initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion",
                "credential-access", "discovery", "lateral-movement", "collection", "command-and-control",
                "exfiltration", "impact"]
TACTIC_ALIAS = {"stealth": "defense-evasion", "defense-impairment": "defense-evasion"}
TECHNIQUE_TACTIC = {
    "T1078": "initial-access", "T1133": "initial-access", "T1190": "initial-access", "T1566": "initial-access",
    "T1059": "execution", "T1204": "execution", "T1569": "execution", "T1047": "execution",
    "T1053": "persistence", "T1543": "persistence", "T1547": "persistence", "T1136": "persistence",
    "T1098": "persistence", "T1546": "persistence", "T1548": "privilege-escalation", "T1068": "privilege-escalation",
    "T1070": "defense-evasion", "T1562": "defense-evasion", "T1218": "defense-evasion", "T1055": "defense-evasion",
    "T1197": "defense-evasion", "T1564": "defense-evasion", "T1027": "defense-evasion",
    "T1003": "credential-access", "T1110": "credential-access", "T1558": "credential-access",
    "T1087": "discovery", "T1033": "discovery", "T1082": "discovery",
    "T1021": "lateral-movement", "T1570": "lateral-movement",
    "T1105": "command-and-control", "T1071": "command-and-control", "T1048": "exfiltration",
    "T1490": "impact", "T1486": "impact", "T1485": "impact", "T1531": "impact",
}
MODULE_TACTIC = {"persistence": "persistence"}
# moduli che leggono gli stessi log con motori diversi: insieme contano come una sola fonte
SOURCE_FAMILY = {"evtx_native": "evtx", "sigma": "evtx", "hayabusa": "evtx", "chainsaw": "evtx"}
IGNORED_PROCESSES = {"conhost.exe"}  # compare come figlio di quasi ogni processo console: solo rumore
IP_KEYS = {"ip", "remote_ip", "src_ip", "source_ip", "dest_ip", "destination_ip", "attacker", "ipaddress", "raddr_ip"}
USER_KEYS = {"user", "username", "targetusername", "subjectusername", "account"}
HOST_KEYS = {"computer", "host", "hostname"}
FILE_KEYS = {"path", "file", "exe", "image", "filename", "targetfilename", "binary", "target"}
RX_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
RX_WIN_PATH = re.compile(r"\b[A-Za-z]:\\(?:Program Files(?: \(x86\))?\\)?[^\s\"'<>|*?;,()]+")
RX_NIX_PATH = re.compile(r"(?<![\w.:/-])/(?:tmp|var/tmp|dev/shm|etc|usr|opt|home|root|var|srv|bin|sbin)/[^\s\"'<>|;,()]+")
RX_PROC = re.compile(r"\b[\w.-]+\.(?:exe|dll|ps1|bat|vbs|scr)\b", re.I)
RX_USER_TEXT = re.compile(r"\b[Uu]tente:?\s+['\"]?([A-Za-z0-9_.$-]{2,32})")


def _norm_ip(value: str) -> Optional[str]:
    try:
        ip = ipaddress.ip_address(value.strip().replace("::ffff:", ""))
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return None
    return str(ip)


def _walk(obj: Any, depth: int = 0) -> Iterable[Tuple[str, Any]]:
    """Coppie (chiave, valore) di un'evidenza, esclusa la citazione."""
    if depth > 3:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "cite":
                continue
            yield str(k), v
            if isinstance(v, (dict, list)):
                yield from _walk(v, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:50]:
            if isinstance(item, (dict, list)):
                yield from _walk(item, depth + 1)


def _clean_path(value: str) -> str:
    return value.strip().strip("\"'").rstrip(".,;:)")


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1] or path


def entities_of(text_parts: Iterable[str], evidence: Dict[str, Any]) -> Set[Tuple[str, str]]:
    """Entita' (tipo, valore) citate da un rilevamento."""
    from ..modules.ioc import extract_iocs

    out: Set[Tuple[str, str]] = set()
    for key, value in _walk(evidence):
        k = key.lower()
        values = value if isinstance(value, list) else [value]
        for v in values[:20]:
            if not isinstance(v, (str, int)) or isinstance(v, bool):
                continue
            s = str(v).strip()
            if not s or len(s) > 300:
                continue
            if k in IP_KEYS:
                ip = _norm_ip(s)
                if ip:
                    out.add(("ip", ip))
            elif k in USER_KEYS or k == "users":
                if s.lower() not in IGNORED_USERS:
                    out.add(("user", s))
            elif k in HOST_KEYS:
                out.add(("host", s.lower()))
            elif k in FILE_KEYS and ("/" in s or "\\" in s):
                out.add(("file", _clean_path(s)))
    text = "\n".join(t for t in text_parts if t)
    for m in RX_IPV4.finditer(text):
        ip = _norm_ip(m.group(0))
        if ip:
            out.add(("ip", ip))
    found = extract_iocs(text, include_private=False)
    for kind in ("sha256", "sha1", "md5"):
        for h in found.get(kind, []):
            out.add(("hash", h.lower()))
    for d in found.get("domain", []):
        out.add(("domain", d))
    for u in found.get("url", []):
        out.add(("url", u))
    for e in found.get("email", []):
        out.add(("email", e.lower()))
    for rx in (RX_WIN_PATH, RX_NIX_PATH):
        for m in rx.finditer(text):
            out.add(("file", _clean_path(m.group(0))))
    for m in RX_PROC.finditer(text):
        out.add(("process", m.group(0).lower()))
    for m in RX_USER_TEXT.finditer(text):
        name = m.group(1)
        if name.lower() not in IGNORED_USERS | IGNORED_USER_WORDS and not name.isdigit():
            out.add(("user", name))
    return out


def _label(kind: str, value: str) -> str:
    if kind == "file":
        return _basename(value)
    return value if len(value) <= 48 else value[:45] + "…"


class _Graph:
    def __init__(self) -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def node(self, kind: str, value: str) -> str:
        nid = f"{kind}:{value}"
        if nid not in self.nodes:
            self.nodes[nid] = {"id": nid, "type": kind, "value": value, "label": _label(kind, value),
                               "severity": "info", "modules": set(), "strong": set(), "findings": []}
        return nid

    def edge(self, a: str, b: str, relation: str, severity: str = "info", origin: Optional[str] = None) -> None:
        """Arco non orientato; con `origin` (uno dei due estremi) l'arco e' orientato da origin all'altro."""
        if a == b:
            return
        key = (a, b) if a < b else (b, a)
        e = self.edges.setdefault(key, {"source": key[0], "target": key[1], "relations": [], "weight": 0,
                                        "severity": "info"})
        if origin and "from" not in e:
            e["from"] = origin
        e["weight"] += 1
        if relation and relation not in e["relations"] and len(e["relations"]) < 5:
            e["relations"].append(relation)
        if severity_rank(severity) > severity_rank(e["severity"]):
            e["severity"] = severity


def _record_link(g: _Graph, d: Dict[str, Any], relation: str) -> None:
    """Un dizionario di dati (es. un login riuscito) che nomina due entita' gia' note le collega."""
    ents = [(k, v) for k, v in entities_of([], d)]
    known = [g.node(k, v) for k, v in ents if f"{k}:{v}" in g.nodes]
    for a, b in combinations(sorted(set(known)), 2):
        g.edge(a, b, relation)


def build_graph(case: Case) -> Dict[str, Any]:
    """Costruisce nodi, archi e correlazioni dagli artefatti del caso (senza scrivere nulla)."""
    g = _Graph()
    per_entity: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    timed: List[Dict[str, Any]] = []
    artifacts = [(p, a) for p, a in case.iter_artifacts() if a.get("module") != MODULE]
    for _path, art in artifacts:
        module = art.get("module", "?")
        for f in art.get("findings", []):
            sev = f.get("severity", "info")
            ents = entities_of([f.get("title", ""), f.get("detail", "")], f.get("evidence") or {})
            if not ents:
                continue
            when = finding_time(f.get("evidence") or {})
            node_ids = {f"{k}:{v}" for k, v in ents}
            if when and (f.get("evidence") or {}).get("computer"):
                node_ids.add(f"host:{str(f['evidence']['computer']).lower()}")
            timed.append({"ts": when, "tactic": finding_tactic(module, f.get("evidence") or {}), "module": module,
                          "severity": sev, "title": f.get("title", ""), "nodes": node_ids,
                          "cite": (f.get("evidence") or {}).get("cite")})
            ids = []
            for kind, value in sorted(ents)[:MAX_ENTITIES_PER_FINDING * 3]:
                nid = g.node(kind, value)
                n = g.nodes[nid]
                n["modules"].add(module)
                if severity_rank(sev) >= severity_rank("medium"):
                    n["strong"].add(SOURCE_FAMILY.get(module, module))
                if severity_rank(sev) > severity_rank(n["severity"]):
                    n["severity"] = sev
                ref = {"module": module, "severity": sev, "title": f.get("title", ""),
                       "cite": (f.get("evidence") or {}).get("cite")}
                n["findings"].append(ref)
                per_entity[nid].append(ref)
                ids.append((nid, kind))
            ids = ids[:MAX_ENTITIES_PER_FINDING]
            rel = f"{module}: {f.get('title', '')[:70]}"
            if len(ids) <= MAX_CLIQUE:
                for (a, _), (b, _) in combinations(ids, 2):
                    g.edge(a, b, rel, sev)
            else:  # troppi: collega ogni entita' alla piu' "pesante" (ip/user/hash prima)
                order = {"ip": 0, "user": 1, "hash": 2, "file": 3, "domain": 4}
                hub = min(ids, key=lambda x: order.get(x[1], 9))[0]
                for nid, _k in ids:
                    if nid != hub:
                        g.edge(hub, nid, rel, sev)
    # legami di contesto dai dati grezzi: solo fra entita' gia' presenti nei rilevamenti
    for _path, art in artifacts:
        _context_links(g, art.get("data"), art.get("module", "?"))
    _process_tree(g, artifacts)
    result = _finalize(g)
    sequences = _sequences(timed)
    result["sequences"] = sequences
    result["stats"]["sequences"] = len(sequences)
    result["timeline"] = [
        {"ts": i["ts"].isoformat(), "tactic": i["tactic"], "module": i["module"], "severity": i["severity"],
         "title": i["title"], "nodes": sorted(i["nodes"] & {n["id"] for n in result["nodes"]})[:6]}
        for i in sorted((t for t in timed if t["ts"] and severity_rank(t["severity"]) >= severity_rank("medium")),
                        key=lambda t: t["ts"])[:200]]
    return result


def _context_links(g: _Graph, data: Any, module: str) -> None:
    budget = [4000]

    def visit(obj: Any, depth: int) -> None:
        if depth > 4 or budget[0] <= 0:
            return
        if isinstance(obj, dict):
            budget[0] -= 1
            keys = {str(k).lower() for k in obj}
            if len(keys & (IP_KEYS | USER_KEYS | HOST_KEYS | FILE_KEYS)) >= 2:
                _record_link(g, obj, f"{module}: dato correlato")
            for k, v in obj.items():
                if k != "processes" and isinstance(v, (dict, list)):  # i processi hanno un trattamento dedicato
                    visit(v, depth + 1)
        elif isinstance(obj, list):
            for item in obj[:2000]:
                visit(item, depth + 1)

    visit(data, 0)


def parse_ts(value: Any) -> Optional[dt.datetime]:
    """Data ISO 8601 (con o senza frazioni/fuso) in UTC; None se non riconoscibile o senza anno."""
    if not isinstance(value, str):
        return None
    m = re.match(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d+))?\s*(Z|[+-]\d\d:?\d\d)?$", value.strip())
    if not m:
        return None
    y, mo, d, h, mi, sec, frac, tz = m.groups()
    try:
        t = dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(sec), int((frac or "0")[:6].ljust(6, "0")),
                        tzinfo=dt.timezone.utc)
    except ValueError:
        return None
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        t -= sign * dt.timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
    return t


def finding_time(evidence: Dict[str, Any]) -> Optional[dt.datetime]:
    for key in TS_KEYS:
        t = parse_ts(evidence.get(key))
        if t:
            return t
    return None


def finding_tactic(module: str, evidence: Dict[str, Any]) -> Optional[str]:
    """Fase ATT&CK di un rilevamento: dai tag Sigma, dalla tecnica MITRE o dal modulo."""
    for t in evidence.get("tactics") or []:
        t = TACTIC_ALIAS.get(str(t).lower(), str(t).lower())
        if t in TACTIC_ORDER:
            return t
    for tech in re.findall(r"T\d{4}", str(evidence.get("mitre") or "")):
        if tech in TECHNIQUE_TACTIC:
            return TECHNIQUE_TACTIC[tech]
    return MODULE_TACTIC.get(module)


def _process_records(artifacts: List[Tuple[Path, Dict[str, Any]]]) -> List[Tuple[str, Dict[str, Any]]]:
    """(modulo, record) di processi: dal triage live e dagli eventi EVTX nativi/Sigma."""
    out: List[Tuple[str, Dict[str, Any]]] = []
    for _p, art in artifacts:
        module, data = art.get("module", "?"), art.get("data")
        if module == "triage" and isinstance(data, dict):
            for p in (data.get("processes") or [])[:5000]:
                if isinstance(p, dict) and p.get("pid") is not None and (p.get("name") or p.get("exe")):
                    out.append((module, {"key": f"pid:{p['pid']}", "parent_key": f"pid:{p.get('ppid')}",
                                         "name": str(p.get("name") or "").lower() or _basename(str(p["exe"])).lower(),
                                         "image": p.get("exe") or "", "cmd": p.get("cmdline") or "",
                                         "ts": p.get("create_time_utc") or "", "computer": ""}))
        elif isinstance(data, dict):
            files = data.get("files") if isinstance(data.get("files"), list) else [data]
            for fd in files:
                for p in (fd.get("processes") or [])[:5000] if isinstance(fd, dict) else []:
                    if isinstance(p, dict) and p.get("name"):
                        out.append((module, p))
    return out


def _process_tree(g: _Graph, artifacts: List[Tuple[Path, Dict[str, Any]]]) -> int:
    """Aggiunge le relazioni padre -> figlio dei processi coinvolti in rilevamenti (e dei loro antenati)."""
    records = _process_records(artifacts)
    if not records:
        return 0
    by_key: Dict[Tuple[str, str], Tuple[str, Dict[str, Any]]] = {}
    for module, r in records:
        if r.get("key"):
            by_key[(r.get("computer", ""), r["key"])] = (module, r)
    file_nodes = {n["value"].lower(): nid for nid, n in g.nodes.items() if n["type"] == "file"}
    known_procs = {n["value"] for n in g.nodes.values() if n["type"] == "process"}
    children_added: Dict[str, int] = defaultdict(int)
    added = 0

    def pnode(name: str, image: str) -> str:
        nid = g.node("process", name)
        if image and image.lower() in file_nodes:
            g.edge(nid, file_nodes[image.lower()], "eseguibile")
        return nid

    for module, r in records:
        name, image = r.get("name", ""), r.get("image", "")
        if name in IGNORED_PROCESSES:
            continue
        if not (name in known_procs or (image and image.lower() in file_nodes)):
            continue
        child = pnode(name, image)
        cur, depth = r, 0
        while depth < MAX_ANCESTORS:
            parent_rec = by_key.get((cur.get("computer", ""), cur.get("parent_key", "")))
            if parent_rec:
                pr = parent_rec[1]
                pname, pimage = pr.get("name", ""), pr.get("image", "")
            else:
                pname, pimage = cur.get("parent_name", ""), cur.get("parent_image", "")
                pr = None
            if not pname or pname in IGNORED_PROCESSES:
                break
            parent = pnode(pname, pimage)
            if parent != child and children_added[parent] < MAX_CHILDREN_PER_PARENT * 4:
                g.edge(parent, child, f"avvia: {cur.get('cmd', '')[:80]}".rstrip(": "), origin=parent)
                children_added[parent] += 1
                added += 1
            if pr is None or pr is cur:
                break
            child, cur, depth = parent, pr, depth + 1
    # connessioni del triage verso IP gia' noti
    pid_name = {rec["key"]: rec["name"] for m, rec in records if m == "triage" and rec.get("key")}
    for _p, art in artifacts:
        if art.get("module") != "triage" or not isinstance(art.get("data"), dict):
            continue
        for c in (art["data"].get("connections") or [])[:5000]:
            ip = _norm_ip(str(c.get("remote_ip") or "")) if isinstance(c, dict) else None
            pn = pid_name.get(f"pid:{c.get('pid')}") if ip else None
            if ip and pn and f"ip:{ip}" in g.nodes and f"process:{pn}" in g.nodes:
                g.edge(f"process:{pn}", f"ip:{ip}", f"connessione {c.get('status', '')}".strip(), origin=f"process:{pn}")
    return added


def _sequences(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Catene di rilevamenti (>= 3 fasi ATT&CK in ordine crescente) vicini nel tempo e legati da entita' comuni."""
    items = [i for i in items if i["tactic"] and i["ts"] and severity_rank(i["severity"]) >= severity_rank("medium")]
    parent = list(range(len(items)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    owner: Dict[str, int] = {}
    for idx, it in enumerate(items):
        for nid in it["nodes"]:
            if nid.split(":", 1)[0] in ("host", "ip", "user", "hash", "domain", "file"):
                if nid in owner:
                    parent[find(idx)] = find(owner[nid])
                else:
                    owner[nid] = idx
    groups: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    for idx, it in enumerate(items):
        groups[find(idx)].append(it)

    out = []
    for members in groups.values():
        members.sort(key=lambda i: i["ts"])
        members = members[:500]
        n = len(members)
        rank = [TACTIC_ORDER.index(m["tactic"]) for m in members]
        # catena piu' lunga con fasi crescenti, tutta entro la finestra temporale dalla sua prima voce
        length, prev = [1] * n, [None] * n
        start = [m["ts"] for m in members]
        for j in range(n):
            for i in range(j):
                if rank[i] < rank[j] and members[j]["ts"] - start[i] <= SEQUENCE_WINDOW and length[i] + 1 > length[j]:
                    length[j], prev[j], start[j] = length[i] + 1, i, start[i]
        tail = max(range(n), key=lambda k: (length[k], -k))
        best: List[int] = []
        k: Optional[int] = tail
        while k is not None:
            best.append(k)
            k = prev[k]
        best.reverse()
        if len(best) < MIN_SEQUENCE_PHASES:
            continue
        chain = [members[k] for k in best]
        phases = [c["tactic"] for c in chain]
        shared = sorted({nid for c in chain for nid in c["nodes"]})
        hosts = [x.split(":", 1)[1] for x in shared if x.startswith("host:")]
        severe = any(p in ("credential-access", "impact") for p in phases) or len(chain) >= 4
        out.append({"severity": "critical" if severe else "high", "phases": phases, "hosts": hosts[:3],
                    "start": chain[0]["ts"].isoformat(), "end": chain[-1]["ts"].isoformat(),
                    "seconds": int((chain[-1]["ts"] - chain[0]["ts"]).total_seconds()),
                    "steps": [{"ts": c["ts"].isoformat(), "tactic": c["tactic"], "module": c["module"],
                               "severity": c["severity"], "title": c["title"], "cite": c["cite"]} for c in chain],
                    "entities": shared[:20]})
    out.sort(key=lambda s: (-severity_rank(s["severity"]), -len(s["phases"]), s["start"]))
    return out


def _bump(sev: str) -> str:
    return SEVERITIES[min(len(SEVERITIES) - 1, severity_rank(sev) + 1)]


def _finalize(g: _Graph) -> Dict[str, Any]:
    correlations: List[Dict[str, Any]] = []
    for nid, n in g.nodes.items():
        mods = sorted(n["modules"])
        strong = n.pop("strong")  # moduli con almeno un rilevamento di gravita' media o superiore
        n["modules"] = mods
        n["sources"] = len({SOURCE_FAMILY.get(m, m) for m in mods})  # fonti indipendenti
        n["findings"] = n["findings"][:50]
        n["finding_count"] = len(n["findings"])
        if (n["type"] in CORRELATED_TYPES and len({SOURCE_FAMILY.get(m, m) for m in mods}) >= 2
                and severity_rank(n["severity"]) >= severity_rank("medium")):
            sev = n["severity"]
            if len(strong) >= 2:  # conferma indipendente da due fonti: la gravita' sale di un livello
                sev = _bump(sev)
            members = sorted(n["findings"], key=lambda r: -severity_rank(r["severity"]))
            correlations.append({"entity": nid, "type": n["type"], "value": n["value"], "label": n["label"],
                                 "modules": mods, "severity": sev, "findings": members[:8], "total": len(n["findings"])})
    correlations.sort(key=lambda c: (-severity_rank(c["severity"]), -len(c["modules"]), c["entity"]))

    degree: Dict[str, int] = defaultdict(int)
    for (a, b) in g.edges:
        degree[a] += 1
        degree[b] += 1
    ranked = sorted(g.nodes.values(), key=lambda n: (-severity_rank(n["severity"]), -len(n["modules"]),
                                                     -degree[n["id"]], n["id"]))
    keep = {n["id"] for n in ranked[:MAX_NODES]}
    nodes = []
    for n in ranked:
        if n["id"] in keep:
            nodes.append({**n, "degree": degree[n["id"]]})
    edges = [e for e in g.edges.values() if e["source"] in keep and e["target"] in keep]
    return {"generated_utc": utc_now(), "nodes": nodes, "edges": edges, "correlations": correlations,
            "stats": {"nodes_total": len(g.nodes), "nodes_shown": len(nodes), "edges": len(edges),
                      "correlations": len(correlations)}}


def correlation_findings(graph: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for c in graph["correlations"]:
        lines = [f"{r['module']}: {r['title']}" for r in c["findings"]]
        title = (f"Correlazione: {c['type']} {c['label']} compare in {len(c['modules'])} moduli "
                 f"({', '.join(c['modules'])})")
        cite_ref = next((r["cite"] for r in c["findings"] if r.get("cite")), None)
        evidence: Dict[str, Any] = {"entity": c["entity"], "modules": c["modules"], "occurrences": c["total"],
                                    "related": lines}
        if cite_ref:
            evidence["cite"] = cite_ref
        out.append(Finding(MODULE, c["severity"], title,
                           "La stessa entita' e' citata da fonti indipendenti: " + "; ".join(lines[:5]), evidence))
    for seq in graph.get("sequences", []):
        where = f" su {', '.join(seq['hosts'])}" if seq["hosts"] else ""
        mins = max(1, seq["seconds"] // 60)
        cite_ref = next((s["cite"] for s in seq["steps"] if s.get("cite")), None)
        evidence = {"phases": seq["phases"], "start": seq["start"], "end": seq["end"], "hosts": seq["hosts"],
                    "steps": [f"{s['ts']} {s['tactic']}: {s['module']}: {s['title']}" for s in seq["steps"]]}
        if cite_ref:
            evidence["cite"] = cite_ref
        out.append(Finding(MODULE, seq["severity"],
                           f"Sequenza sospetta{where}: {' -> '.join(seq['phases'])} in {mins} min",
                           "Rilevamenti di fasi diverse dell'intrusione, vicini nel tempo e legati dalle stesse entita': "
                           + "; ".join(f"{s['tactic']}: {s['title']}" for s in seq["steps"][:6]), evidence))
    return out


def safe_json_for_html(obj: Any) -> str:
    """JSON incorporabile in uno <script>: nessuna sequenza che possa chiuderlo o aprire commenti."""
    return (json.dumps(obj, ensure_ascii=False, default=str)
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def write_graph(case: Case, graph: Dict[str, Any]) -> Dict[str, Path]:
    from .graph_html import render_html

    json_path = case.reports / "graph.json"
    html_path = case.reports / "graph.html"
    payload = {**graph, "case": {"name": case.meta.get("name"), "case_id": case.meta.get("case_id")}}
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    html_path.write_text(render_html(payload), encoding="utf-8")
    case.register_file(json_path, action="graph_generated")
    case.register_file(html_path, action="graph_generated")
    return {"html": html_path, "json": json_path}


def run_graph(case: Case) -> Tuple[Dict[str, Any], List[Finding], Dict[str, Path]]:
    """Costruisce il grafo, salva i file e (se cambiano) le correlazioni come artefatto del caso."""
    graph = build_graph(case)
    findings = correlation_findings(graph)
    paths = write_graph(case, graph)
    signature = sorted((f.severity, f.title) for f in findings)
    previous = [a for _p, a in case.iter_artifacts() if a.get("module") == MODULE]
    last = sorted((f["severity"], f["title"]) for f in previous[-1]["findings"]) if previous else None
    if signature != (last if last is not None else []):  # un artefatto nuovo sostituisce il precedente
        case.save_artifact(MODULE, graph["stats"], findings)
    case.refresh_index()
    return graph, findings, paths
