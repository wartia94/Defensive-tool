import base64
import datetime as dt
import json
import os
from pathlib import Path

import pytest

from defensive_tool import steps
from defensive_tool.core import evtx, sigma
from defensive_tool.core.case import Case
from defensive_tool.core.evidence import verify_citations
from evtx_builder import build_evtx

T0 = dt.datetime(2026, 3, 1, 10)


def ev(eid, data, channel="Security", provider="Microsoft-Windows-Security-Auditing", rid=1):
    e = evtx.EvtxEvent(record_id=rid, timestamp="", event_id=eid, provider=provider, channel=channel,
                       computer="H", data=data)
    return e


def rule(detection, logsource=None, **extra):
    doc = {"title": "t", "id": "x", "level": "high", "logsource": logsource or {"product": "windows", "service": "security"},
           "detection": detection, **extra}
    return sigma.compile_rule(doc)


def matches(r, event):
    return r.match(sigma.event_context(event))


# --- valori e modificatori ------------------------------------------------------------------
def test_plain_values_are_case_insensitive_and_wildcards_work():
    r = rule({"s": {"Image": ["C:\\Windows\\sys*\\cmd.exe", "evil?.exe"]}, "condition": "s"})
    assert matches(r, ev(1, {"Image": "c:\\windows\\system32\\CMD.EXE"}))
    assert matches(r, ev(1, {"Image": "EVIL1.exe"}))
    assert not matches(r, ev(1, {"Image": "evil12.exe"}))


def test_escapes_follow_sigma_rules():
    lit = rule({"s": {"A": "a\\*b"}, "condition": "s"})  # \* = asterisco letterale
    assert matches(lit, ev(1, {"A": "a*b"})) and not matches(lit, ev(1, {"A": "axb"}))
    dbl = rule({"s": {"A|contains": "\\\\server\\\\share"}, "condition": "s"})  # \\ = una barra
    assert matches(dbl, ev(1, {"A": "x \\server\\share y"}))


def test_string_modifiers():
    r = rule({"s": {"CommandLine|contains|all": ["-nop", "hidden"], "Image|endswith": ".exe",
                    "User|startswith": "CORP\\"}, "condition": "s"})
    assert matches(r, ev(1, {"CommandLine": "ps -NOP -w Hidden", "Image": "a.exe", "User": "corp\\bob"}))
    assert not matches(r, ev(1, {"CommandLine": "ps -nop", "Image": "a.exe", "User": "CORP\\bob"}))


def test_regex_cidr_numeric_exists_and_null():
    r = rule({"s": {"CommandLine|re": r"\b\d{3}\.\d+", "Ip|cidr": "10.0.0.0/8", "Port|gt": 1024,
                    "Opt|exists": False, "Missing": None}, "condition": "s"})
    assert matches(r, ev(1, {"CommandLine": "x 123.45", "Ip": "10.2.3.4", "Port": "8080"}))
    assert not matches(r, ev(1, {"CommandLine": "x 123.45", "Ip": "11.2.3.4", "Port": "8080"}))
    assert not matches(r, ev(1, {"CommandLine": "x 123.45", "Ip": "10.2.3.4", "Port": "80"}))
    assert not matches(r, ev(1, {"CommandLine": "x 123.45", "Ip": "10.2.3.4", "Port": "8080", "Opt": "1"}))


def test_windash_base64_and_offset():
    r = rule({"s": {"CommandLine|contains|windash": " -enc "}, "condition": "s"})
    assert matches(r, ev(1, {"CommandLine": "powershell /enc AAAA"}))
    assert not matches(r, ev(1, {"CommandLine": "powershell -encx AAAA"}))
    assert matches(r, ev(1, {"CommandLine": "powershell \u2013enc AAAA"}))
    b64 = rule({"s": {"CommandLine|base64offset|contains": "IEX"}, "condition": "s"})
    for pad in ("", "x", "xx"):
        blob = base64.b64encode((pad + "IEX (New-Object)").encode()).decode()
        assert matches(b64, ev(1, {"CommandLine": f"powershell {blob}"})), pad
    wide = rule({"s": {"CommandLine|base64offset|contains|utf16le": "IEX"}, "condition": "s"})
    blob = base64.b64encode("..IEX..".encode("utf-16-le")).decode()
    assert matches(wide, ev(1, {"CommandLine": blob}))


def test_base64offset_variants_match_pysigma_reference():
    # valori calcolati con l'algoritmo di pySigma (sigma_base64offset_encode); prima ignoravamo la lunghezza
    assert sigma._base64_variants(b"iex(New", True) == ["aWV4KE5ld", "lleChOZX", "pZXgoTmV3"]
    assert sigma._base64_variants(b"IEX (New", True) == ["SUVYIChOZX", "lFWCAoTmV3", "JRVggKE5ld"]
    assert sigma._base64_variants(b"IEX", True) == ["SUVY", "lFW", "JRV"]
    for pad in ("", " ", "  ", "xyz", "xy"):
        blob = base64.b64encode((pad + "iex(New-Object x").encode()).decode()
        r = rule({"s": {"CommandLine|base64offset|contains": "iex(New"}, "condition": "s"})
        assert matches(r, ev(4688, {"CommandLine": blob}))


def test_base64_values_are_case_sensitive():
    """Il base64 dipende dalle maiuscole: lo stesso testo con altre maiuscole non e' la stessa codifica
    (confrontarlo senza distinzione produceva falsi positivi su righe di comando normali)."""
    for mod in ("base64", "base64offset"):
        r = rule({"s": {f"CommandLine|{mod}|contains": "iex(New"}, "condition": "s"})
        blob = base64.b64encode(b"iex(New-Object Net.WebClient)").decode()
        if mod == "base64offset":
            assert matches(r, ev(4688, {"CommandLine": f"powershell {blob}"}))
        else:
            exact = base64.b64encode(b"iex(New").decode()
            assert matches(r, ev(4688, {"CommandLine": f"powershell {exact}"}))
        assert not matches(r, ev(4688, {"CommandLine": "powershell " + blob.lower()}))
        assert not matches(r, ev(4688, {"CommandLine": "powershell " + blob.upper()}))
    plain = rule({"s": {"CommandLine|contains": "SQBFAFgA"}, "condition": "s"})
    assert matches(plain, ev(4688, {"CommandLine": "x sqbfafga"}))  # senza modificatore resta case-insensitive


def test_booleans_keywords_and_spaced_field_names():
    r = rule({"s": {"HasFullTrust": True}, "condition": "s"})
    assert matches(r, ev(1, {"HasFullTrust": "true"}))
    kw = rule({"s": ["mimikatz", "sekurlsa"], "condition": "s"})
    assert matches(kw, ev(1, {"Anything": "run MiMiKaTz now"})) and not matches(kw, ev(1, {"A": "calc"}))
    sp = rule({"s": {"NewValue|contains": "Exclusions"}, "condition": "s"})
    assert matches(sp, ev(5007, {"New Value": "HKLM\\...\\Exclusions\\Paths\\C:\\x"}))


# --- condizioni ------------------------------------------------------------------------------------
def test_condition_logic():
    det = {"sel_a": {"A": "1"}, "sel_b": {"B": "1"}, "filter": {"C": "1"}}
    cases = {
        "sel_a and sel_b": ({"A": "1", "B": "1"}, True),
        "sel_a and not filter": ({"A": "1", "C": "1"}, False),
        "(sel_a or sel_b) and not filter": ({"B": "1"}, True),
        "1 of sel_*": ({"B": "1"}, True),
        "all of sel_*": ({"B": "1"}, False),
        "all of them": ({"A": "1", "B": "1", "C": "1"}, True),
        "1 of them": ({"Z": "1"}, False),
        "not sel_a or sel_b": ({"A": "1"}, False),
    }
    for cond, (data, expected) in cases.items():
        assert matches(rule({**det, "condition": cond}), ev(1, data)) is expected, cond


def test_list_of_maps_is_or():
    r = rule({"s": [{"A": "1"}, {"B": "2", "C": "3"}], "condition": "s"})
    assert matches(r, ev(1, {"A": "1"})) and matches(r, ev(1, {"B": "2", "C": "3"}))
    assert not matches(r, ev(1, {"B": "2"}))


# --- regole non supportate: saltate con motivo, mai ignorate in silenzio -------------------
@pytest.mark.parametrize("doc,why", [
    ({"detection": {"s": {"A": "1"}, "condition": "s | count() > 5"}}, "aggregazione"),
    ({"detection": {"s": {"A|fieldref": "B"}, "condition": "s"}}, "fieldref"),
    ({"detection": {"s": {"A|zzz": "1"}, "condition": "s"}}, "zzz"),
    ({"correlation": {"type": "event_count"}}, "correlazione"),
    ({"detection": {"s": {"A": "1"}, "condition": "s"}, "logsource": {"product": "linux"}}, "non Windows"),
    ({"detection": {"s": {"A": "1"}, "condition": "s"}, "logsource": {"product": "windows", "category": "boh"}},
     "senza mappatura"),
])
def test_unsupported_rules_report_reason(tmp_path, doc, why):
    (tmp_path / "r.json").write_text(json.dumps({"title": "x", "logsource": {"product": "windows", "service": "security"},
                                                 **doc}), encoding="utf-8")
    rs = sigma.load_rules(tmp_path)
    assert not rs.rules and len(rs.skipped) == 1 and why in rs.skipped[0][1]


def test_invalid_condition_is_reported_not_raised(tmp_path):
    (tmp_path / "r.json").write_text(json.dumps({"title": "x", "logsource": {"service": "security"},
                                                 "detection": {"s": {"A": "1"}, "condition": "s and nope"}}))
    rs = sigma.load_rules(tmp_path)
    assert not rs.rules and "nope" in rs.skipped[0][1]


# --- mappatura degli eventi ---------------------------------------------------------------
def test_process_creation_applies_to_security_4688_and_sysmon_1():
    r = rule({"s": {"Image|endswith": "\\vssadmin.exe", "ParentImage|endswith": "\\cmd.exe"}, "condition": "s"},
             {"product": "windows", "category": "process_creation"})
    rs = sigma.RuleSet(rules=[r])
    sec = ev(4688, {"NewProcessName": "C:\\Windows\\System32\\vssadmin.exe", "ParentProcessName": "C:\\Windows\\cmd.exe"})
    sysm = ev(1, {"Image": "C:\\x\\vssadmin.exe", "ParentImage": "C:\\x\\cmd.exe"},
              channel="Microsoft-Windows-Sysmon/Operational", provider="Microsoft-Windows-Sysmon")
    other = ev(1, {"Image": "C:\\x\\vssadmin.exe", "ParentImage": "C:\\x\\cmd.exe"})  # 1 su Security: non e' un processo
    assert sigma.evaluate(rs, sec) == [r] and sigma.evaluate(rs, sysm) == [r] and sigma.evaluate(rs, other) == []


def test_service_rules_filter_by_channel():
    r = rule({"s": {"EventID": 7045}, "condition": "s"}, {"product": "windows", "service": "system"})
    rs = sigma.RuleSet(rules=[r])
    assert sigma.evaluate(rs, ev(7045, {}, channel="System")) == [r]
    assert sigma.evaluate(rs, ev(7045, {}, channel="Application")) == []


# --- file di regole e passo completo ----------------------------------------------------------
def _evtx_file(tmp_path):
    events = [
        {"event_id": 4688, "time": T0, "channel": "Security",
         "data": {"NewProcessName": "C:\\Windows\\System32\\vssadmin.exe", "CommandLine": "vssadmin delete shadows /all /quiet",
                  "ParentProcessName": "C:\\Windows\\System32\\cmd.exe", "SubjectUserName": "bob"}},
        {"event_id": 4688, "time": T0 + dt.timedelta(seconds=1), "channel": "Security",
         "data": {"NewProcessName": "C:\\Windows\\notepad.exe", "CommandLine": "notepad a.txt"}},
        {"event_id": 1102, "time": T0 + dt.timedelta(seconds=2), "channel": "Security", "data": {"SubjectUserName": "x"}},
    ]
    p = tmp_path / "Security.evtx"
    p.write_bytes(build_evtx(events))
    return p


def test_bundled_example_rules_load_and_detect(tmp_path):
    pytest.importorskip("yaml")
    rules_dir = Path(__file__).resolve().parent.parent / "rules" / "sigma"
    rs = sigma.load_rules(rules_dir)
    assert len(rs.rules) == 4 and not rs.skipped
    from defensive_tool.modules import sigma_scan

    data, findings = sigma_scan.analyze(_evtx_file(tmp_path), rs)
    titles = {f.title: f for f in findings}
    assert titles["Sigma: Cancellazione di copie shadow o backup da riga di comando"].severity == "critical"
    assert "Sigma: Registro eventi cancellato" in titles
    assert not any("PowerShell" in t for t in titles)
    f = titles["Sigma: Registro eventi cancellato"]
    assert f.evidence["mitre"] == "T1070.001" and f.evidence["tactics"] == ["defense-evasion"]


def test_run_evtx_sigma_engine_cites_and_filters(tmp_path):
    src = _evtx_file(tmp_path)
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.json").write_text(json.dumps({"title": "Shadow", "id": "s1", "level": "critical",
        "tags": ["attack.impact", "attack.t1490"], "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {"s": {"CommandLine|contains|all": ["delete", "shadows"]}, "condition": "s"}}))
    (rules / "b.json").write_text(json.dumps({"title": "Basso", "id": "s2", "level": "low",
        "logsource": {"service": "security", "product": "windows"},
        "detection": {"s": {"EventID": 1102}, "condition": "s"}}))
    (rules / "c.json").write_text(json.dumps({"title": "Aggregata", "logsource": {"service": "security"},
        "detection": {"s": {"EventID": 1}, "condition": "s | count() > 3"}}))
    case = Case(tmp_path / "caso", name="t", analyst="a")
    emit = lambda m, d, f: case.save_artifact(m, d, f)  # noqa: E731
    steps.run_evtx(case, emit, src, engine="sigma", sigma=rules)
    art = next(a for a in case.load_artifacts() if a["module"] == "sigma")
    titles = [f["title"] for f in art["findings"]]
    assert "Sigma: Shadow" in titles and "Sigma: Basso" in titles
    assert any("1 regole Sigma non applicate" in t for t in titles)  # quella con count()
    assert art["data"]["rules_loaded"] == 2 and art["data"]["rules_skipped"] == 1
    res = verify_citations(case)
    assert res["checked"] == 2 and res["verified"] == 2
    # livello minimo
    case2 = Case(tmp_path / "caso2", name="t", analyst="a")
    steps.run_evtx(case2, lambda m, d, f: case2.save_artifact(m, d, f), src, engine="sigma", sigma=rules, min_level="high")
    art2 = next(a for a in case2.load_artifacts() if a["module"] == "sigma")
    assert [f["title"] for f in art2["findings"] if f["severity"] != "info"] == ["Sigma: Shadow"]


def test_sigma_engine_requires_rules(tmp_path):
    case = Case(tmp_path / "caso", name="t", analyst="a")
    with pytest.raises(RuntimeError, match="--sigma"):
        steps.run_evtx(case, lambda *a: None, _evtx_file(tmp_path), engine="sigma")
    empty = tmp_path / "vuota"
    empty.mkdir()
    with pytest.raises(RuntimeError, match="nessuna regola"):
        steps.run_evtx(case, lambda *a: None, _evtx_file(tmp_path), engine="sigma", sigma=empty)
    with pytest.raises(FileNotFoundError):
        sigma.load_rules(tmp_path / "non_esiste")


REGRESSION = os.environ.get("DTOOL_SIGMA_REPO")


@pytest.mark.skipif(not REGRESSION or not Path(REGRESSION).is_dir(), reason="DTOOL_SIGMA_REPO non impostata")
def test_sigmahq_regression_samples():
    """Per ogni EVTX di regressione di SigmaHQ la regola omonima deve scattare almeno una volta."""
    pytest.importorskip("yaml")
    root = Path(REGRESSION)
    rs = sigma.load_rules(root / "rules", include_deprecated=True)
    by_id = {r.id: r for r in rs.rules}
    checked, missed = 0, []
    for f in sorted((root / "regression_data" / "rules" / "windows").rglob("*.evtx")):
        r = by_id.get(f.stem)
        if r is None:
            continue
        checked += 1
        hit = any(r in rs.for_event(e.channel, e.event_id) and r.match(sigma.event_context(e))
                  for e in evtx.iter_events(f))
        if not hit:
            missed.append(f.stem)
    assert checked > 300 and not missed, missed[:10]
