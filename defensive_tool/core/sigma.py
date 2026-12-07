"""Motore Sigma nativo per eventi Windows (nessuno strumento esterno).

Legge regole Sigma (YAML o JSON), le compila e le valuta sugli eventi letti da `core/evtx.py`.
Supporta i modificatori piu' usati (contains, startswith, endswith, all, re, cidr, windash,
base64, base64offset, lt/lte/gt/gte, exists, utf16le/wide), i caratteri jolly `*` e `?`,
selezioni a mappa/lista/parole chiave e condizioni con and/or/not, parentesi e
`1 of`/`all of` su `them` o su un prefisso (`selection_*`).

Una regola che usa qualcosa di non supportato (aggregazioni `count()`, regole di correlazione,
`fieldref`, modificatori sconosciuti) non viene applicata in silenzio: viene saltata e il motivo
compare nel riepilogo, cosi' non si crede coperta una tecnica che non lo e'.

Il YAML richiede PyYAML (`pip install defensive-tool[sigma]`); i file `.json` no.
"""

from __future__ import annotations

import base64
import fnmatch
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .evtx import EvtxEvent

LEVELS = {"informational": "info", "info": "info", "low": "low", "medium": "medium", "high": "high",
          "critical": "critical"}
LEVEL_ORDER = ["info", "low", "medium", "high", "critical"]
DASHES = ("-", "/", "–", "—", "―")
MAX_RULE_BYTES = 512 * 1024


class SigmaError(ValueError):
    """Regola non valida."""


class Unsupported(SigmaError):
    """Regola valida ma che usa funzioni che questo motore non implementa."""


# --- corrispondenza dei valori ---------------------------------------------------------
def _glob_regex(pattern: str, start: bool, end: bool) -> str:
    """Converte un valore Sigma con jolly in un'espressione regolare (escape: `\\*`, `\\?`, `\\\\`)."""
    out: List[str] = []
    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        nxt = pattern[i + 1] if i + 1 < n else ""
        if c == "\\" and nxt in ("*", "?", "\\"):  # come pySigma: \* \? e \\ sono caratteri letterali
            out.append(re.escape(nxt))
            i += 2
        elif c == "*":
            out.append(".*")
            i += 1
        elif c == "?":
            out.append(".")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    body = "".join(out)
    return ("" if start else ".*") + body + ("" if end else ".*")


def _has_wildcard(pattern: str) -> bool:
    return bool(re.search(r"[*?]", pattern)) or "\\\\" in pattern


def _windash_variants(value: str) -> List[str]:
    positions = [m.start() for m in re.finditer(r"(?:(?<=\s)|^)-", value)][:3]
    if not positions:
        return [value]
    variants = [value]
    for pos in positions:
        variants = [v[:pos] + d + v[pos + 1:] for v in variants for d in DASHES]
    return list(dict.fromkeys(variants))


def _base64_variants(raw: bytes, offset: bool) -> List[str]:
    """Forme base64 di `raw`; con `offset` anche le tre posizioni in cui puo' cadere dentro un testo piu' lungo."""
    if not offset:
        return [base64.b64encode(raw).decode()]
    starts, ends = (0, 2, 3), (None, -3, -2)
    # come pySigma: la fine del frammento stabile dipende anche dalla lunghezza (padding e caratteri instabili)
    return [base64.b64encode(i * b" " + raw).decode()[starts[i]:ends[(len(raw) + i) % 3]] for i in range(3)]


def _compile_value(value: Any, mods: Sequence[str]) -> Callable[[Any], bool]:
    """Predicato su un singolo valore dell'evento (stringa o None)."""
    kind = next((m for m in mods if m in ("contains", "startswith", "endswith", "re", "cidr", "lt", "lte", "gt", "gte")), "")
    if value is None:
        return lambda v: v is None or v == ""
    if kind in ("lt", "lte", "gt", "gte"):
        limit = float(value)
        ops = {"lt": lambda a: a < limit, "lte": lambda a: a <= limit, "gt": lambda a: a > limit,
               "gte": lambda a: a >= limit}

        def num(v: Any) -> bool:
            try:
                return ops[kind](float(int(v, 0)) if isinstance(v, str) and v.lower().startswith("0x") else float(v))
            except (TypeError, ValueError):
                return False
        return num
    if kind == "cidr":
        net = ipaddress.ip_network(str(value), strict=False)

        def in_net(v: Any) -> bool:
            try:
                return ipaddress.ip_address(str(v).strip()) in net
            except ValueError:
                return False
        return in_net
    if kind == "re":
        flags = 0
        if "i" in mods:
            flags |= re.IGNORECASE
        if "m" in mods:
            flags |= re.MULTILINE
        if "s" in mods:
            flags |= re.DOTALL
        rx = re.compile(str(value), flags)
        return lambda v: v is not None and rx.search(str(v)) is not None

    texts: List[str]
    is_b64 = "base64" in mods or "base64offset" in mods
    if is_b64:
        enc = "utf-16-le" if ("utf16le" in mods or "wide" in mods) else "utf-8"
        texts = _base64_variants(str(value).encode(enc), "base64offset" in mods)
        wildcard = False
    else:
        texts = _windash_variants(str(value)) if "windash" in mods else [str(value)]
        if "utf16le" in mods or "wide" in mods:
            texts = [t.encode("utf-16-le").decode("latin-1") for t in texts]
        wildcard = any(_has_wildcard(t) for t in texts)
    start = kind != "contains" and kind != "endswith"
    end = kind != "contains" and kind != "startswith"
    if isinstance(value, bool) and not kind:
        want = str(value).lower()
        return lambda v: v is not None and str(v).strip().lower() == want
    if isinstance(value, (int, float)) and not kind:
        want = str(value)
        return lambda v: v is not None and str(v).strip() == want
    if is_b64:
        # il base64 distingue maiuscole e minuscole: con un confronto case-insensitive i frammenti brevi
        # (es. "iex(New" con offset) cadono in testo qualunque e danno falsi positivi
        if kind == "contains":
            return lambda v: v is not None and any(t in str(v) for t in texts)
        if kind == "startswith":
            return lambda v: v is not None and any(str(v).startswith(t) for t in texts)
        if kind == "endswith":
            return lambda v: v is not None and any(str(v).endswith(t) for t in texts)
        return lambda v: v is not None and str(v) in texts
    if not wildcard:
        low = [t.lower() for t in texts]
        if kind == "contains":
            return lambda v: v is not None and any(t in str(v).lower() for t in low)
        if kind == "startswith":
            return lambda v: v is not None and any(str(v).lower().startswith(t) for t in low)
        if kind == "endswith":
            return lambda v: v is not None and any(str(v).lower().endswith(t) for t in low)
        return lambda v: v is not None and str(v).lower() in low
    rx = re.compile("|".join(f"(?:{_glob_regex(t, start, end)})" for t in texts), re.IGNORECASE | re.DOTALL)
    return lambda v: v is not None and rx.fullmatch(str(v)) is not None


KNOWN_MODS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "windash", "base64",
              "base64offset", "lt", "lte", "gt", "gte", "exists", "utf16le", "wide"}


def _compile_field(key: str, expected: Any) -> Callable[[Dict[str, str]], bool]:
    parts = key.split("|")
    name, mods = parts[0], [m.lower() for m in parts[1:]]
    for m in mods:
        if m not in KNOWN_MODS:
            raise Unsupported(f"modificatore '{m}' non supportato")
    lname = name.lower()
    if "exists" in mods:
        want = bool(expected) if not isinstance(expected, str) else expected.lower() == "true"
        return lambda ctx: (lname in ctx and ctx[lname] != "") == want
    values = expected if isinstance(expected, list) else [expected]
    if any(isinstance(v, (dict, list)) for v in values):
        raise SigmaError(f"valore non valido per '{key}'")
    preds = [_compile_value(v, mods) for v in values]
    use_all = "all" in mods

    def check(ctx: Dict[str, str]) -> bool:
        got = ctx.get(lname)
        results = (p(got) for p in preds)
        return all(results) if use_all else any(results)
    return check


def _compile_keywords(words: List[Any]) -> Callable[[Dict[str, str]], bool]:
    preds = [_compile_value(w, ["contains"]) for w in words]

    def check(ctx: Dict[str, str]) -> bool:
        return any(p(v) for v in ctx.values() for p in preds)
    return check


def _compile_selection(sel: Any) -> Callable[[Dict[str, str]], bool]:
    if isinstance(sel, dict):
        checks = [_compile_field(k, v) for k, v in sel.items()]
        if not checks:
            raise SigmaError("selezione vuota")
        return lambda ctx: all(c(ctx) for c in checks)
    if isinstance(sel, list):
        if all(isinstance(x, dict) for x in sel):
            subs = [_compile_selection(x) for x in sel]
            return lambda ctx: any(s(ctx) for s in subs)
        if all(not isinstance(x, (dict, list)) for x in sel):
            return _compile_keywords(sel)
        raise SigmaError("selezione mista non valida")
    if sel is None or isinstance(sel, (str, int, float)):
        return _compile_keywords([sel])
    raise SigmaError("selezione non valida")


# --- condizioni ---------------------------------------------------------------------------
_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


def _tokenize(text: str) -> List[str]:
    return _TOKEN.findall(text)


class _CondParser:
    def __init__(self, tokens: List[str], names: List[str]) -> None:
        self.t, self.i, self.names = tokens, 0, names

    def peek(self) -> Optional[str]:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> str:
        tok = self.t[self.i]
        self.i += 1
        return tok

    def parse(self) -> Callable[[Callable[[str], bool]], bool]:
        node = self.p_or()
        if self.peek() is not None:
            raise SigmaError(f"condizione non valida vicino a '{self.peek()}'")
        return node

    def p_or(self):
        left = self.p_and()
        while (self.peek() or "").lower() == "or":
            self.take()
            right = self.p_and()
            left = (lambda a, b: lambda g: a(g) or b(g))(left, right)
        return left

    def p_and(self):
        left = self.p_not()
        while (self.peek() or "").lower() == "and":
            self.take()
            right = self.p_not()
            left = (lambda a, b: lambda g: a(g) and b(g))(left, right)
        return left

    def p_not(self):
        if (self.peek() or "").lower() == "not":
            self.take()
            inner = self.p_not()
            return lambda g: not inner(g)
        return self.p_atom()

    def p_atom(self):
        tok = self.peek()
        if tok is None:
            raise SigmaError("condizione incompleta")
        if tok == "(":
            self.take()
            node = self.p_or()
            if self.peek() != ")":
                raise SigmaError("parentesi non chiusa")
            self.take()
            return node
        if tok.lower() in ("1", "all") and self.i + 1 < len(self.t) and self.t[self.i + 1].lower() == "of":
            quant = self.take().lower()
            self.take()
            target = self.take()
            if target.lower() == "them":
                chosen = [n for n in self.names if not n.startswith("_")]
            else:
                chosen = [n for n in self.names if fnmatch.fnmatchcase(n, target)]
            if not chosen:
                raise SigmaError(f"nessuna selezione corrisponde a '{target}'")
            if quant == "all":
                return lambda g, c=chosen: all(g(n) for n in c)
            return lambda g, c=chosen: any(g(n) for n in c)
        if tok in ("|",) or tok.lower() in ("near", "count", "min", "max", "sum", "avg"):
            raise Unsupported("aggregazioni non supportate")
        if tok not in self.names:
            raise SigmaError(f"selezione sconosciuta '{tok}'")
        self.take()
        return lambda g, n=tok: g(n)


# --- regole ----------------------------------------------------------------------------------
CATEGORY_MAP: Dict[str, List[Tuple[str, Optional[Set[int]]]]] = {
    "process_creation": [("security", {4688}), ("sysmon", {1})],
    "network_connection": [("sysmon", {3})],
    "file_event": [("sysmon", {11})],
    "file_delete": [("sysmon", {23, 26})],
    "file_change": [("sysmon", {2})],
    "file_rename": [("sysmon", {11})],
    "registry_set": [("sysmon", {13})],
    "registry_add": [("sysmon", {12})],
    "registry_delete": [("sysmon", {12})],
    "registry_event": [("sysmon", {12, 13, 14})],
    "registry_rename": [("sysmon", {14})],
    "image_load": [("sysmon", {7})],
    "driver_load": [("sysmon", {6})],
    "process_access": [("sysmon", {10})],
    "create_remote_thread": [("sysmon", {8})],
    "dns_query": [("sysmon", {22})],
    "pipe_created": [("sysmon", {17, 18})],
    "create_stream_hash": [("sysmon", {15})],
    "process_tampering": [("sysmon", {25})],
    "raw_access_thread": [("sysmon", {9})],
    "wmi_event": [("sysmon", {19, 20, 21})],
    "ps_script": [("powershell", {4104})],
    "ps_module": [("powershell", {4103})],
    "ps_classic_start": [("powershell-classic", {400})],
    "ps_classic_provider_start": [("powershell-classic", {600})],
    "ps_classic_script": [("powershell-classic", {800})],
}
# nome del servizio Sigma -> sottostringa del canale (normalizzato: minuscolo, solo lettere/cifre)
SERVICE_CHANNEL = {
    "security": "security", "system": "system", "application": "application",
    "powershell": "powershelloperational", "powershell-classic": "windowspowershell",
    "sysmon": "sysmonoperational", "windefend": "windowsdefender", "taskscheduler": "taskscheduler",
    "wmi": "wmiactivity", "bits-client": "bitsclient", "codeintegrity-operational": "codeintegrity",
    "firewall-as": "firewall", "dns-server": "dnsserver", "ntlm": "ntlm",
    "terminalservices-localsessionmanager": "terminalserviceslocalsessionmanager",
    "smbclient-security": "smbclient", "smbclient-connectivity": "smbclient", "driver-framework": "driverframework",
    "appxdeployment-server": "appxdeployment", "msexchange-management": "exchange",
}


def _norm_channel(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _channel_matches(key: str, channel_norm: str) -> bool:
    if key == "security":
        return channel_norm == "security"
    if key in ("system", "application"):
        return channel_norm == key
    if key == "powershell":
        return "powershell" in channel_norm and "operational" in channel_norm
    if key == "powershell-classic":
        return channel_norm == "windowspowershell"
    needle = SERVICE_CHANNEL.get(key, _norm_channel(key))
    return needle in channel_norm


@dataclass
class Rule:
    id: str
    title: str
    level: str
    status: str
    tags: List[str]
    description: str
    source: str
    targets: List[Tuple[str, Optional[Set[int]]]]
    category: str
    service: str
    match: Callable[[Dict[str, str]], bool] = field(repr=False, default=lambda ctx: False)

    @property
    def mitre(self) -> List[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags if re.match(r"attack\.t\d{4}", t.lower())]

    @property
    def tactics(self) -> List[str]:
        return [t.split(".", 1)[1].lower() for t in self.tags
                if t.lower().startswith("attack.") and not re.match(r"attack\.[tgs]\d", t.lower())]


def compile_rule(doc: Dict[str, Any], source: str = "") -> Rule:
    if not isinstance(doc, dict):
        raise SigmaError("la regola non e' una mappa")
    if "correlation" in doc:
        raise Unsupported("regola di correlazione non supportata")
    det = doc.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise SigmaError("manca detection/condition")
    cond = det["condition"]
    conds = cond if isinstance(cond, list) else [cond]
    if any("|" in str(c) for c in conds):
        raise Unsupported("aggregazione (count/near) non supportata")
    if "timeframe" in det:
        raise Unsupported("timeframe non supportato")
    sels = {k: v for k, v in det.items() if k not in ("condition", "timeframe")}
    compiled = {name: _compile_selection(v) for name, v in sels.items()}
    names = list(compiled)
    parsers = [_CondParser(_tokenize(str(c)), names).parse() for c in conds]
    ls = doc.get("logsource") or {}
    product = str(ls.get("product", "windows")).lower()
    if product != "windows":
        raise Unsupported(f"prodotto '{product}' non Windows")
    category, service = str(ls.get("category") or ""), str(ls.get("service") or "")
    if category:
        if category not in CATEGORY_MAP:
            raise Unsupported(f"categoria '{category}' senza mappatura")
        targets = list(CATEGORY_MAP[category])
    elif service:
        targets = [(service, None)]
    else:
        targets = [("", None)]

    def match(ctx: Dict[str, str]) -> bool:
        cache: Dict[str, bool] = {}

        def get(n: str) -> bool:
            if n not in cache:
                cache[n] = compiled[n](ctx)
            return cache[n]
        return any(p(get) for p in parsers)

    level = LEVELS.get(str(doc.get("level", "medium")).lower(), "medium")
    tags = [str(t) for t in (doc.get("tags") or []) if isinstance(t, str)]
    return Rule(id=str(doc.get("id", "")), title=str(doc.get("title", "regola senza titolo")), level=level,
                status=str(doc.get("status", "")), tags=tags, description=str(doc.get("description", "")),
                source=source, targets=targets, category=category, service=service, match=match)


def _load_docs(path: Path) -> List[Dict[str, Any]]:
    if path.stat().st_size > MAX_RULE_BYTES:
        raise SigmaError("file di regole troppo grande")
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError("PyYAML non installato: pip install pyyaml (oppure defensive-tool[sigma]); "
                           "in alternativa usare regole in formato .json") from exc
    return [d for d in yaml.safe_load_all(text) if d]


@dataclass
class RuleSet:
    rules: List[Rule] = field(default_factory=list)
    skipped: List[Tuple[str, str]] = field(default_factory=list)  # (file, motivo)
    _cache: Dict[Tuple[str, int], List[Rule]] = field(default_factory=dict, repr=False)

    def for_event(self, channel: str, event_id: int) -> List[Rule]:
        key = (_norm_channel(channel), event_id)
        if key not in self._cache:
            out = []
            for r in self.rules:
                for ch_key, ids in r.targets:
                    if (ids is None or event_id in ids) and (not ch_key or _channel_matches(ch_key, key[0])):
                        out.append(r)
                        break
            self._cache[key] = out
        return self._cache[key]

    def skipped_reasons(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for _f, why in self.skipped:
            counts[why] = counts.get(why, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def load_rules(path: Path, min_level: str = "info", include_deprecated: bool = False) -> RuleSet:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"percorso regole Sigma inesistente: {path}")
    files = [path] if path.is_file() else sorted(p for p in path.rglob("*")
                                                  if p.is_file() and p.suffix.lower() in (".yml", ".yaml", ".json"))
    rs = RuleSet()
    floor = LEVEL_ORDER.index(min_level)
    for f in files:
        try:
            docs = _load_docs(f)
        except RuntimeError:
            raise
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            rs.skipped.append((str(f), f"file illeggibile: {str(exc)[:60]}"))
            continue
        except Exception as exc:  # YAML non valido
            rs.skipped.append((str(f), f"YAML non valido: {str(exc)[:60]}"))
            continue
        for doc in docs:
            try:
                if isinstance(doc, dict) and str(doc.get("status", "")).lower() in ("deprecated", "unsupported") \
                        and not include_deprecated:
                    rs.skipped.append((str(f), "regola deprecata"))
                    continue
                rule = compile_rule(doc, str(f))
            except Unsupported as exc:
                rs.skipped.append((str(f), str(exc)))
                continue
            except (SigmaError, re.error, ValueError, TypeError) as exc:
                rs.skipped.append((str(f), f"regola non valida: {str(exc)[:60]}"))
                continue
            if LEVEL_ORDER.index(rule.level) >= floor:
                rs.rules.append(rule)
    return rs


# --- eventi -------------------------------------------------------------------------------------
_ALIASES_4688 = {"image": "newprocessname", "parentimage": "parentprocessname", "processid": "newprocessid",
                 "parentprocessid": "processid_parent", "currentdirectory": "currentdirectory",
                 "integritylevel": "mandatorylabel"}


def event_context(ev: EvtxEvent) -> Dict[str, str]:
    """Campi dell'evento con chiavi minuscole, piu' i campi speciali e gli alias dei nomi Sysmon."""
    ctx = {k.lower(): v for k, v in ev.data.items()}
    for k, v in ev.data.items():  # alcuni canali (es. Defender) hanno nomi con spazi: 'New Value' -> newvalue
        if " " in k:
            ctx.setdefault(k.replace(" ", "").lower(), v)
    ctx.setdefault("eventid", str(ev.event_id))
    ctx.setdefault("channel", ev.channel)
    ctx.setdefault("provider_name", ev.provider)
    ctx.setdefault("computer", ev.computer)
    if ev.event_id == 4688 and ev.channel.lower() == "security":
        for sysmon_name, native in _ALIASES_4688.items():
            if native in ctx:
                ctx.setdefault(sysmon_name, ctx[native])
        if "parentprocessid" not in ctx and "processid" in ev.data:
            ctx["parentprocessid"] = ev.data["ProcessId"]
        user, dom = ctx.get("subjectusername"), ctx.get("subjectdomainname")
        if user:
            ctx.setdefault("user", f"{dom}\\{user}" if dom else user)
    return ctx


def evaluate(rules: RuleSet, ev: EvtxEvent) -> List[Rule]:
    candidates = rules.for_event(ev.channel, ev.event_id)
    if not candidates:
        return []
    ctx = event_context(ev)
    return [r for r in candidates if r.match(ctx)]
