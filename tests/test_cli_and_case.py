import json

from defensive_tool.cli import main
from defensive_tool.core.case import Case
from defensive_tool.core.findings import Finding


def test_open_existing_never_creates_a_case(tmp_path):
    missing = tmp_path / "typo"
    try:
        Case.open_existing(missing)
        raise AssertionError("doveva fallire")
    except FileNotFoundError:
        pass
    assert not missing.exists()
    Case(tmp_path / "ok")
    assert Case.open_existing(tmp_path / "ok").meta["name"] == "ok"


def test_verify_and_report_on_a_wrong_path_fail_without_creating_it(tmp_path, capsys):
    wrong = tmp_path / "sbagliato"
    assert main(["verify", "--case", str(wrong)]) == 1
    assert main(["report", "--case", str(wrong)]) == 1
    assert not wrong.exists()


def test_generated_entry_file_and_indexes(tmp_path):
    case = Case(tmp_path / "caso", name="Incidente 42", analyst="mario")
    case.save_artifact("demo", {"x": 1}, [Finding("demo", "critical", "Accesso sospetto", ""),
                                          Finding("demo", "info", "Nota")])
    text = (case.root / "AGENTS.md").read_text(encoding="utf-8")
    assert text.startswith("<!-- generato da dtool")
    assert "# Caso: Incidente 42" in text
    assert "[CRITICAL] Accesso sospetto" in text
    assert "critical 1, info 1" in text
    idx = (case.artifacts / "_index.md").read_text(encoding="utf-8")
    assert "demo, 2 rilevamenti" in idx
    # i file generati non sono prove: restano fuori dalla custodia e dal conteggio degli artefatti
    assert "AGENTS.md" not in case.custody_log.read_text(encoding="utf-8")
    assert len(case.load_artifacts()) == 1
    assert case.verify_custody() == []


def test_external_index_shows_registered_hash(tmp_path):
    case = Case(tmp_path / "caso")
    f = case.external_dir("tool") / "out.txt"
    f.write_text("dati")
    digest = case.register_file(f)
    case.refresh_index()
    idx = (case.external / "_index.md").read_text(encoding="utf-8")
    assert "tool/out.txt" in idx and digest[:16] in idx


def test_hash_ioc_logs_commands_end_to_end(tmp_path, capsys):
    case_dir = str(tmp_path / "caso")
    data = tmp_path / "dato.txt"
    data.write_text("visita 203.0.113.66\n")
    lst = tmp_path / "ioc.txt"
    lst.write_text("203.0.113.66\n")
    log = tmp_path / "auth.log"
    log.write_text("Dec  7 10:00:00 srv useradd[1]: new user: name=backdoor, UID=1001\n")

    assert main(["hash", str(data), "--case", case_dir]) == 0
    assert main(["ioc", str(data), "--list", str(lst), "--case", case_dir, "--print"]) == 0
    assert main(["logs", str(log), "--case", case_dir]) == 0
    assert main(["report", "--case", case_dir]) == 0
    assert main(["verify", "--case", case_dir]) == 0
    out = capsys.readouterr().out
    assert "IOC noto trovato" in out and "backdoor" in out and "Citazioni delle prove: 2/2" in out

    summary = json.loads((tmp_path / "caso" / "reports" / "report.json").read_text(encoding="utf-8"))
    assert summary["citations"]["verified"] == 2
    assert main(["verify", "--case", case_dir]) == 0
    data.write_text("modificato 203.0.113.66\n")  # il file registrato nella custodia cambia
    assert main(["verify", "--case", case_dir]) == 2


def test_playbook_cli(tmp_path, capsys):
    assert main(["playbook", "list"]) == 0
    assert "quick-triage" in capsys.readouterr().out
    assert main(["playbook", "validate", "memory-forensics"]) == 1  # manca --var image
    assert main(["playbook", "validate", "memory-forensics", "--var", "image=x"]) == 0
    assert main(["playbook", "validate", "memory-forensics", "--var", "senza-uguale"]) == 1

    f = tmp_path / "a.bin"
    f.write_bytes(b"1")
    pb = tmp_path / "p.json"
    pb.write_text(json.dumps({"name": "p", "steps": [{"id": "01", "module": "hash", "params": {"paths": ["${f}"]}},
                                                     {"id": "02", "module": "report"}], "vars": {"f": None}}))
    case_dir = str(tmp_path / "caso")
    assert main(["playbook", "run", str(pb), "--case", case_dir, "--var", f"f={f}"]) == 0
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"name": "bad", "steps": [{"id": "01", "module": "yara",
                                                         "params": {"target": str(tmp_path), "rules": str(tmp_path / "no")}}]}))
    assert main(["playbook", "run", str(bad), "--case", case_dir]) == 3
    assert "Fase fallita: 01" in capsys.readouterr().out
