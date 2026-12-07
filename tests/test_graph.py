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
