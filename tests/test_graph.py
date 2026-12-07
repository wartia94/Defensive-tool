import datetime as dt
import json
import re

from defensive_tool import playbook, steps
from defensive_tool.cli import main
from defensive_tool.core import graph as G
from defensive_tool.core.case import Case
from defensive_tool.core.evidence import verify_citations
from defensive_tool.core.findings import Finding, cite
from defensive_tool.modules import logs, winevents
from evtx_builder import build_evtx

ATTACKER = "203.0.113.9"


def _case(tmp_path):
    return Case(tmp_path / "caso", name="t", analyst="a")


def _auth_artifact(case, tmp_path):
    lines = [f"Dec  7 10:00:{i:02d} srv sshd[1]: Failed password for root from {ATTACKER} port 22 ssh2"
             for i in range(12)]
    lines.append(f"Dec  7 10:01:00 srv sshd[2]: Accepted password for root from {ATTACKER} port 22 ssh2")
    src = tmp_path / "auth.log"
    src.write_text("\n".join(lines) + "\n", encoding="utf-8")
    data, findings = logs.analyze_auth(logs.read_lines([src]), brute_threshold=10)
    case.save_artifact("logs_auth", data, findings)


def _evtx_artifact(case, tmp_path):
    t0 = dt.datetime(2026, 3, 1, 10)
    events = [{"event_id": 4625, "time": t0 + dt.timedelta(seconds=i), "channel": "Security",
               "data": {"TargetUserName": "administrator", "IpAddress": ATTACKER}} for i in range(11)]
    src = tmp_path / "Security.evtx"
    src.write_bytes(build_evtx(events))
    steps.run_evtx(case, lambda m, d, f: case.save_artifact(m, d, f), src)


def _correlations(case):
    return [f for a in case.load_artifacts() if a["module"] == "correlate" for f in a["findings"]]


def test_same_ip_in_two_modules_is_correlated_and_cited(tmp_path):
    case = _case(tmp_path)
    _auth_artifact(case, tmp_path)
    _evtx_artifact(case, tmp_path)
    graph, findings, paths = G.run_graph(case)
    ip_corr = [f for f in findings if ATTACKER in f.title]
    assert len(ip_corr) == 1
    assert set(ip_corr[0].evidence["modules"]) == {"logs_auth", "evtx_native"}
    assert ip_corr[0].severity == "critical"  # massimo "critical", gia' al tetto
    assert paths["html"].is_file() and paths["json"].is_file()
    node = next(n for n in graph["nodes"] if n["id"] == f"ip:{ATTACKER}")
    assert node["modules"] == ["evtx_native", "logs_auth"]
    # la correlazione eredita una citazione e la verifica la ritrova nel file sorgente
    res = verify_citations(case)
    assert res["checked"] > 0 and not res["mismatched"] and not res["unverifiable"]
    assert len(_correlations(case)) == len(findings)


def test_single_module_or_low_severity_is_not_correlated(tmp_path):
    case = _case(tmp_path)
    case.save_artifact("a", {}, [Finding("a", "high", "Connessione verso 198.51.100.7", "", {"ip": "198.51.100.7"})])
    case.save_artifact("b", {}, [Finding("b", "low", "Visto 198.51.100.7", "", {"ip": "198.51.100.7"})])
    case.save_artifact("c", {}, [Finding("c", "high", "Solo qui", "", {"ip": "198.51.100.99"})])
    graph, findings, _ = G.run_graph(case)
    # l'IP in comune compare in due moduli ma solo uno e' >= medium: correlato, senza aumentare la gravita'
    assert [(f.severity, f.evidence["entity"]) for f in findings] == [("high", "ip:198.51.100.7")]


def test_severity_is_raised_when_three_modules_agree(tmp_path):
    case = _case(tmp_path)
    for m in ("a", "b", "c"):
        case.save_artifact(m, {}, [Finding(m, "medium", f"{m} vede 198.51.100.7", "", {"ip": "198.51.100.7"})])
    _, findings, _ = G.run_graph(case)
    assert [f.severity for f in findings] == ["high"]


def test_rerun_is_stable_and_new_evidence_replaces_old(tmp_path):
    case = _case(tmp_path)
    for m in ("a", "b"):
        case.save_artifact(m, {}, [Finding(m, "medium", f"{m} vede 198.51.100.7", "", {"ip": "198.51.100.7"})])
    G.run_graph(case)
    G.run_graph(case)
    assert len(list(case.artifacts.glob("correlate_*.json"))) == 1  # nessun duplicato se nulla cambia
    case.save_artifact("c", {}, [Finding("c", "medium", "c vede 198.51.100.7", "", {"ip": "198.51.100.7"})])
    G.run_graph(case)
    assert len(list(case.artifacts.glob("correlate_*.json"))) == 2
    assert len(_correlations(case)) == 1  # conta solo l'ultimo artefatto di correlazione
    assert "c" in _correlations(case)[0]["evidence"]["modules"]


def test_context_links_connect_known_entities(tmp_path):
    case = _case(tmp_path)
    case.save_artifact("x", {"logins": [{"user": "deploy", "ip": "198.51.100.7"}]},
                       [Finding("x", "medium", "Sospetto 198.51.100.7", "", {"ip": "198.51.100.7"}),
                        Finding("x", "medium", "Utente deploy creato", "", {"user": "deploy"})])
    graph, _, _ = G.run_graph(case)
    ids = {(e["source"], e["target"]) for e in graph["edges"]}
    assert ("ip:198.51.100.7", "user:deploy") in ids or ("user:deploy", "ip:198.51.100.7") in ids


def test_html_is_self_contained_and_neutralizes_hostile_data(tmp_path):
    case = _case(tmp_path)
    evil = "</script><img src=x onerror=alert(1)>"
    for m in ("a", "b"):
        case.save_artifact(m, {}, [Finding(m, "high", f"{m}: {evil} da 198.51.100.7", f"<b>{evil}</b>",
                                           {"ip": "198.51.100.7", "user": evil})])
    _, _, paths = G.run_graph(case)
    page = paths["html"].read_text(encoding="utf-8")
    assert page.count("</script>") == 2 and "<img" not in page  # solo le due chiusure reali
    assert "Content-Security-Policy" in page
    assert not re.search(r'(?:src|href)\s*=\s*["\']?https?://', page)
    # il JSON incorporato si legge e contiene il testo ostile come semplice dato
    blob = page.split('<script type="application/json" id="data">')[1].split("</script>")[0]
    data = json.loads(blob)
    assert any(evil in n["value"] for n in data["nodes"])
    assert "innerHTML" not in page  # il testo entra solo con textContent


def test_cli_graph_and_playbooks_include_graph_step(tmp_path, capsys):
    case = _case(tmp_path)
    _auth_artifact(case, tmp_path)
    _evtx_artifact(case, tmp_path)
    assert main(["graph", "--case", str(case.root)]) == 0
    out = capsys.readouterr().out
    assert "correlazioni" in out and "graph.html" in out
    assert main(["verify", "--case", str(case.root)]) == 0
    for name in playbook.builtin_names():
        pb = playbook.load_playbook(name)
        mods = [s["module"] for s in pb["steps"]]
        assert mods[-2:] == ["graph", "report"], name


# --- alberi dei processi e sequenze temporali --------------------------------------------------
T0 = dt.datetime(2026, 3, 1, 10)


def _ev(eid, data, minutes=0, channel="Security", provider="Microsoft-Windows-Security-Auditing"):
    return {"event_id": eid, "time": T0 + dt.timedelta(minutes=minutes), "channel": channel, "provider": provider,
            "computer": "SRV01", "data": data}


def _run_evtx(case, tmp_path, events, name="Security.evtx"):
    src = tmp_path / name
    src.write_bytes(build_evtx(events))
    steps.run_evtx(case, lambda m, d, f: case.save_artifact(m, d, f), src)
    return src


def _directed(graph):
    out = set()
    for e in graph["edges"]:
        if "from" in e:
            out.add((e["from"], e["target"] if e["source"] == e["from"] else e["source"]))
    return out


def test_parse_ts_variants():
    assert G.parse_ts("2026-03-01T10:00:00.123456Z") == dt.datetime(2026, 3, 1, 10, 0, 0, 123456, tzinfo=dt.timezone.utc)
    assert G.parse_ts("2026-03-01 10:00:00+02:00") == dt.datetime(2026, 3, 1, 8, 0, tzinfo=dt.timezone.utc)
    assert G.parse_ts("2026-03-01T10:00:00.1234567Z").microsecond == 123456
    assert G.parse_ts("Dec  7 10:00:00") is None and G.parse_ts(None) is None and G.parse_ts("2026-13-01T00:00:00") is None


def test_process_tree_from_security_4688_with_ancestors(tmp_path):
    case = _case(tmp_path)
    ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    events = [
        _ev(4688, {"NewProcessName": r"C:\Windows\explorer.exe", "NewProcessId": "0x10", "ProcessId": "0x4",
                   "CommandLine": "", "SubjectUserName": "bob"}),
        _ev(4688, {"NewProcessName": r"C:\Windows\System32\cmd.exe", "NewProcessId": "0x20", "ProcessId": "0x10",
                   "CommandLine": "cmd.exe /c x", "SubjectUserName": "bob"}, 1),
        _ev(4688, {"NewProcessName": ps, "NewProcessId": "0x30", "ProcessId": "0x20", "SubjectUserName": "bob",
                   "CommandLine": "powershell.exe -nop -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAA=="}, 2),
        _ev(4688, {"NewProcessName": r"C:\Windows\notepad.exe", "NewProcessId": "0x40", "ProcessId": "0x10",
                   "CommandLine": "notepad.exe", "SubjectUserName": "bob"}, 3),
    ]
    _run_evtx(case, tmp_path, events)
    graph, _, _ = G.run_graph(case)
    d = _directed(graph)
    # la catena fino al processo sospetto c'e' (frecce padre -> figlio), il processo innocuo no
    assert ("process:explorer.exe", "process:cmd.exe") in d
    assert ("process:cmd.exe", "process:powershell.exe") in d
    assert not any("notepad.exe" in b for _a, b in d)


def test_process_tree_from_triage_data_and_connections(tmp_path):
    case = _case(tmp_path)
    procs = [{"pid": 1, "ppid": 0, "name": "init", "exe": "/sbin/init", "cmdline": ""},
             {"pid": 50, "ppid": 1, "name": "nginx", "exe": "/usr/sbin/nginx", "cmdline": "nginx"},
             {"pid": 60, "ppid": 50, "name": "sh", "exe": "/bin/sh", "cmdline": "sh -i"}]
    conns = [{"pid": 60, "remote_ip": "93.184.216.34", "status": "ESTABLISHED"}]
    case.save_artifact("triage", {"processes": procs, "connections": conns}, [
        Finding("triage", "high", "Shell/interprete con connessione esterna: sh", "93.184.216.34:4444",
                {"pid": 60, "ppid": 50, "name": "sh", "exe": "/bin/sh", "cmdline": "sh -i",
                 "remote_ip": "93.184.216.34"})])
    graph, _, _ = G.run_graph(case)
    d = _directed(graph)
    assert ("process:nginx", "process:sh") in d
    assert ("process:sh", "ip:93.184.216.34") in d  # la connessione e' orientata dal processo all'IP


def test_attack_sequence_across_phases_is_found_and_cited(tmp_path):
    case = _case(tmp_path)
    events = [
        _ev(4624, {"TargetUserName": "bob", "IpAddress": "93.184.216.34", "LogonType": "10"}, 0),
        _ev(4688, {"NewProcessName": r"C:\Windows\System32\cmd.exe", "SubjectUserName": "bob",
                   "CommandLine": "powershell -nop -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAA=="}, 5),
        _ev(4698, {"TaskName": "\\Updater", "TaskContent": r"<Command>C:\Users\Public\u.exe</Command>",
                   "SubjectUserName": "bob"}, 9),
        _ev(1102, {"SubjectUserName": "bob"}, 30),
    ]
    _run_evtx(case, tmp_path, events)
    graph, findings, _ = G.run_graph(case)
    seq = next(f for f in findings if f.title.startswith("Sequenza sospetta"))
    assert seq.severity == "critical" and "SRV01".lower() in seq.title
    assert seq.evidence["phases"] == ["initial-access", "execution", "persistence", "defense-evasion"]
    assert graph["stats"]["sequences"] == 1 and len(graph["timeline"]) >= 4
    res = verify_citations(case)
    assert res["checked"] > 0 and not res["mismatched"]


def test_no_sequence_when_too_few_phases_or_too_far_apart(tmp_path):
    two = _case(tmp_path / "a")
    _run_evtx(two, tmp_path, [_ev(1102, {"SubjectUserName": "x"}, 0),
                              _ev(4698, {"TaskName": "t", "TaskContent": "c:\\users\\public\\x"}, 3)])
    assert not [f for f in G.run_graph(two)[1] if f.title.startswith("Sequenza")]
    far = _case(tmp_path / "b")
    _run_evtx(far, tmp_path, [
        _ev(4624, {"TargetUserName": "bob", "IpAddress": "93.184.216.34", "LogonType": "10"}, 0),
        _ev(4698, {"TaskName": "t", "TaskContent": "c:\\users\\public\\x"}, 60 * 30),   # 30 ore dopo
        _ev(1102, {"SubjectUserName": "x"}, 60 * 31)], name="Other.evtx")
    assert not [f for f in G.run_graph(far)[1] if f.title.startswith("Sequenza")]


def test_two_engines_on_the_same_log_are_not_independent_sources(tmp_path):
    case = _case(tmp_path)
    src = _run_evtx(case, tmp_path, [_ev(4720, {"TargetUserName": "support", "SubjectUserName": "mallory"}, 0),
                                     _ev(4732, {"TargetUserName": "Administrators", "MemberSid": "S-1-5-21-1-2-3-9",
                                                "SubjectUserName": "mallory"}, 1)])
    rules = tmp_path / "r"
    rules.mkdir()
    (rules / "a.json").write_text(json.dumps({"title": "Utente creato", "level": "medium", "id": "u1",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {"s": {"EventID": 4720}, "condition": "s"}}))
    steps.run_evtx(case, lambda m, d, f: case.save_artifact(m, d, f), src, engine="sigma", sigma=rules)
    graph, findings, _ = G.run_graph(case)
    # stesso log, due motori: una sola famiglia di fonti, quindi nessuna correlazione
    assert not [f for f in findings if f.title.startswith("Correlazione")]
    host = next(n for n in graph["nodes"] if n["id"] == "host:srv01")
    assert sorted(host["modules"]) == ["evtx_native", "sigma"] and host["sources"] == 1


def test_user_text_extraction_ignores_ordinary_words():
    ents = G.entities_of(["Utente creato", "Utente aggiunto al gruppo", "Utente bob aggiunto al gruppo Administrators",
                          "Utente: alice"], {})
    users = {v for k, v in ents if k == "user"}
    assert users == {"bob", "alice"}
