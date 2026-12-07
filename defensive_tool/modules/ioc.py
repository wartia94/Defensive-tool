"""Indicatori di compromissione: estrazione, confronto con liste e arricchimento.

- estrazione da qualsiasi testo (log, email, report), anche con IOC "defanged"
  come hxxp://evil[.]com o 10[.]0[.]0[.]1
- confronto con liste locali (un IOC per riga, '#' per i commenti)
- arricchimento opzionale con VirusTotal e AbuseIPDB, con chiavi API lette
  dalle variabili d'ambiente VT_API_KEY e ABUSEIPDB_API_KEY
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from ..core.findings import Finding, cite

MODULE = "ioc"

RX = {
    "url": re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\]\)]+", re.IGNORECASE),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b"),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "domain": re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b"),
}
# Estensioni che il regex dei domini scambierebbe per TLD
FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jse", "hta", "lnk", "scr", "msi", "jar",
    "py", "sh", "pl", "rb", "php", "txt", "log", "csv", "json", "xml", "yml", "yaml", "ini", "cfg", "conf",
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf", "zip", "rar", "gz", "tar",
    "png", "jpg", "jpeg", "gif", "bmp", "html", "htm", "evtx", "tmp", "dat", "bin", "service", "timer",
    "plist", "so", "local", "lan", "internal", "localdomain", "md", "pyc", "db", "sqlite",
}


def refang(text: str) -> str:
    replacements = [
        (r"hxxp", "http"), (r"\[\.\]", "."), (r"\(\.\)", "."), (r"\{\.\}", "."), (r"\[dot\]", "."),
        (r"\[:\]", ":"), (r"\[://\]", "://"), (r"\[at\]", "@"), (r"\[@\]", "@"),
    ]
    for pat, rep in replacements:
        text = re.sub(pat, rep, text, flags=re.IGNORECASE)
    return text


def extract_iocs(text: str, include_private: bool = False) -> Dict[str, List[str]]:
    text = refang(text)
    found: Dict[str, Set[str]] = {k: set() for k in RX}
    for kind in ("url", "email", "sha256", "sha1", "md5"):
        found[kind].update(m.group(0).rstrip(".,;") for m in RX[kind].finditer(text))
    # gli hash piu' corti non devono essere sottostringhe di quelli piu' lunghi
    found["sha1"] -= {h for h in found["sha1"] if any(h in s for s in found["sha256"])}
    found["md5"] -= {h for h in found["md5"] if any(h in s for s in found["sha256"] | found["sha1"])}
    for m in RX["ipv4"].finditer(text):
        ip = m.group(0)
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if include_private or addr.is_global:
            found["ipv4"].add(ip)
    for m in RX["domain"].finditer(text):
        d = m.group(0).lower().rstrip(".")
        if d.rsplit(".", 1)[-1] in FILE_EXTENSIONS:
            continue
        found["domain"].add(d)
    return {k: sorted(v) for k, v in found.items() if v}


def load_ioc_list(path: Path) -> Set[str]:
    items = set()
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            items.add(refang(line).lower())
    return items


def match_iocs(extracted: Dict[str, List[str]], known: Set[str]) -> List[Tuple[str, str]]:
    hits = []
    for kind, values in extracted.items():
        for v in values:
            if v.lower() in known:
                hits.append((kind, v))
            elif kind == "url":
                host = (urllib.parse.urlparse(v).hostname or "").lower()
                if host and host in known:
                    hits.append(("url_host", v))
    return hits


def scan_text_sources(paths: Iterable[Path], known: Optional[Set[str]] = None,
                      include_private: bool = False) -> Tuple[Dict[str, Any], List[Finding]]:
    all_iocs: Dict[str, Set[str]] = {}
    per_file: Dict[str, Dict[str, List[str]]] = {}
    findings: List[Finding] = []
    for p in paths:
        p = Path(p)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            findings.append(Finding(MODULE, "info", f"File non leggibile: {p}", str(exc)))
            continue
        iocs = extract_iocs(text, include_private)
        per_file[str(p)] = iocs
        for k, v in iocs.items():
            all_iocs.setdefault(k, set()).update(v)
        if known:
            # il confronto con la lista usa anche gli IP non pubblici: un IOC noto va sempre segnalato
            for kind, value in match_iocs(extract_iocs(text, include_private=True), known):
                findings.append(Finding(MODULE, "high", f"IOC noto trovato in {p.name}: {value}",
                                        f"Tipo: {kind}. Presente nella lista di IOC fornita.",
                                        {"file": str(p), "ioc": value, "type": kind,
                                         "cite": cite(p, value, ignore_case=True)}))
    summary = {k: sorted(v) for k, v in all_iocs.items()}
    findings.append(Finding(MODULE, "info", "IOC estratti",
                            ", ".join(f"{k}: {len(v)}" for k, v in summary.items()) or "nessuno"))
    return {"iocs": summary, "per_file": per_file}, findings


# --- arricchimento ---------------------------------------------------------
def _http_json(url: str, headers: Dict[str, str], timeout: int = 20) -> Dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "defensive-tool/0.1", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"status": resp.status, "body": json.loads(resp.read().decode("utf-8", errors="replace"))}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "error": exc.reason}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {"status": None, "error": str(exc)}


def vt_lookup(value: str, kind: str, api_key: str) -> Dict[str, Any]:
    path = {"md5": "files", "sha1": "files", "sha256": "files", "ipv4": "ip_addresses", "domain": "domains"}[kind]
    res = _http_json(f"https://www.virustotal.com/api/v3/{path}/{urllib.parse.quote(value)}", {"x-apikey": api_key})
    if res.get("status") == 200:
        attrs = res["body"].get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {"source": "virustotal", "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0), "harmless": stats.get("harmless", 0),
                "reputation": attrs.get("reputation"), "names": attrs.get("names", [])[:5]}
    return {"source": "virustotal", "status": res.get("status"), "error": res.get("error", "non trovato")}


def abuseipdb_lookup(ip: str, api_key: str) -> Dict[str, Any]:
    q = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    res = _http_json(f"https://api.abuseipdb.com/api/v2/check?{q}", {"Key": api_key, "Accept": "application/json"})
    if res.get("status") == 200:
        d = res["body"].get("data", {})
        return {"source": "abuseipdb", "abuse_score": d.get("abuseConfidenceScore"),
                "reports": d.get("totalReports"), "country": d.get("countryCode"), "isp": d.get("isp"),
                "usage": d.get("usageType"), "tor": d.get("isTor")}
    return {"source": "abuseipdb", "status": res.get("status"), "error": res.get("error")}


def enrich(iocs: Dict[str, List[str]], limit: int = 25, vt_delay: float = 15.0) -> Tuple[Dict[str, Any], List[Finding]]:
    """Interroga i servizi per cui e' presente una chiave API.

    vt_delay rispetta il limite del piano gratuito di VirusTotal (4 richieste/minuto).
    """
    vt_key = os.environ.get("VT_API_KEY")
    abuse_key = os.environ.get("ABUSEIPDB_API_KEY")
    results: Dict[str, Any] = {}
    findings: List[Finding] = []
    if not vt_key and not abuse_key:
        findings.append(Finding(MODULE, "info", "Arricchimento saltato",
                                "Impostare VT_API_KEY e/o ABUSEIPDB_API_KEY per interrogare i servizi."))
        return results, findings

    queue = [(k, v) for k in ("sha256", "sha1", "md5", "ipv4", "domain") for v in iocs.get(k, [])][:limit]
    vt_calls = 0
    for kind, value in queue:
        res: List[Dict[str, Any]] = []
        if vt_key:
            if vt_calls:
                time.sleep(vt_delay)
            res.append(vt_lookup(value, kind, vt_key))
            vt_calls += 1
        if abuse_key and kind == "ipv4":
            res.append(abuseipdb_lookup(value, abuse_key))
        results[value] = res
        for r in res:
            if r.get("malicious", 0) >= 3 or (r.get("abuse_score") or 0) >= 75:
                findings.append(Finding(MODULE, "high", f"IOC con reputazione malevola: {value}",
                                        f"Fonte {r['source']}", {"ioc": value, "type": kind, "result": r}))
            elif r.get("malicious", 0) >= 1 or (r.get("abuse_score") or 0) >= 25:
                findings.append(Finding(MODULE, "medium", f"IOC con segnalazioni: {value}",
                                        f"Fonte {r['source']}", {"ioc": value, "type": kind, "result": r}))
    return results, findings
