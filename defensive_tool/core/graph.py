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
# i tipi per cui una presenza in piu' moduli ha valore di correlazione
CORRELATED_TYPES = {"ip", "user", "hash", "domain", "url", "email", "file"}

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
        if name.lower() not in IGNORED_USERS and not name.isdigit():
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

    def edge(self, a: str, b: str, relation: str, severity: str = "info") -> None:
        key = (a, b) if a < b else (b, a)
        e = self.edges.setdefault(key, {"source": key[0], "target": key[1], "relations": [], "weight": 0,
                                        "severity": "info"})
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
    artifacts = [(p, a) for p, a in case.iter_artifacts() if a.get("module") != MODULE]
    for _path, art in artifacts:
        module = art.get("module", "?")
        for f in art.get("findings", []):
            sev = f.get("severity", "info")
            ents = entities_of([f.get("title", ""), f.get("detail", "")], f.get("evidence") or {})
            if not ents:
                continue
            ids = []
            for kind, value in sorted(ents)[:MAX_ENTITIES_PER_FINDING * 3]:
                nid = g.node(kind, value)
                n = g.nodes[nid]
                n["modules"].add(module)
                if severity_rank(sev) >= severity_rank("medium"):
                    n["strong"].add(module)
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
    return _finalize(g)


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
            for v in obj.values():
                if isinstance(v, (dict, list)):
                    visit(v, depth + 1)
        elif isinstance(obj, list):
            for item in obj[:2000]:
                visit(item, depth + 1)

    visit(data, 0)


def _bump(sev: str) -> str:
    return SEVERITIES[min(len(SEVERITIES) - 1, severity_rank(sev) + 1)]


def _finalize(g: _Graph) -> Dict[str, Any]:
    correlations: List[Dict[str, Any]] = []
    for nid, n in g.nodes.items():
        mods = sorted(n["modules"])
        strong = n.pop("strong")  # moduli con almeno un rilevamento di gravita' media o superiore
        n["modules"] = mods
        n["findings"] = n["findings"][:50]
        n["finding_count"] = len(n["findings"])
        if (n["type"] in CORRELATED_TYPES and len(mods) >= 2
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
