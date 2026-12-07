import json

import pytest

from defensive_tool import playbook, steps
from defensive_tool.core.case import Case


def _pb(tmp_path, steps_, **extra):
    pb = {"name": "prova", "steps": steps_, **extra}
    path = tmp_path / "prova.json"
    path.write_text(json.dumps(pb), encoding="utf-8")
    return playbook.load_playbook(str(path))


def _case(tmp_path):
    return Case(tmp_path / "caso", name="t", analyst="a")


def _verdicts(case, name="prova"):
    base = case.playbook_dir / name
    return {d.name: (d / "check.md").read_text(encoding="utf-8").splitlines()[0]
            for d in sorted(base.iterdir()) if d.is_dir()}


def test_all_builtin_playbooks_are_valid():
    names = playbook.builtin_names()
    assert {"quick-triage", "linux-ir", "windows-ir", "memory-forensics", "ioc-sweep"} <= set(names)
    for name in names:
        pb = playbook.load_playbook(name)
        needed = {k: "x" for k, v in (pb.get("vars") or {}).items() if v is None}
        assert playbook.resolve(pb, needed)


def test_validation_reports_every_problem_at_once(tmp_path):
    pb = _pb(tmp_path, [
        {"id": "01_a", "module": "triage", "params": {"hash_executables": True}},
        {"id": "01_a", "module": "nonexistent"},
        {"id": "03 spazio", "module": "hash"},
        {"id": "04_b", "module": "yara", "params": {"target": "${missing}"}, "on_fail": "boh"},
    ], vars={"image": None})
    with pytest.raises(playbook.PlaybookError) as exc:
        playbook.resolve(pb, {"typo": "1"})
    text = " | ".join(exc.value.problems)
    for expected in ["parametro sconosciuto per triage: hash_executables", "id duplicato",
                     "modulo sconosciuto: nonexistent", "id mancante o non valido",
                     "parametro obbligatorio mancante per hash: paths",
                     "parametro obbligatorio mancante per yara: rules",
                     "variabile ${missing} non dichiarata", "on_fail deve essere",
                     "variabile obbligatoria mancante: image", "variabile non dichiarata nel playbook: typo"]:
        assert expected in text, expected


def test_variables_are_substituted_including_lists(tmp_path):
    pb = _pb(tmp_path, [{"id": "01", "module": "ioc", "params": {"files": ["${src}"], "ioc_list": "${lst}"}}],
             vars={"src": None, "lst": "default.txt"})
    resolved = playbook.resolve(pb, {"src": "a.txt"})
    assert resolved[0]["params"] == {"files": ["a.txt"], "ioc_list": "default.txt"}


def test_successful_run_writes_verdicts_and_keeps_custody_valid(tmp_path):
    f = tmp_path / "dato.bin"
    f.write_bytes(b"abc")
    pb = _pb(tmp_path, [{"id": "01_hash", "module": "hash", "params": {"paths": [str(f)]}},
                        {"id": "02_report", "module": "report"}])
    case = _case(tmp_path)
    out = playbook.run_playbook(case, pb, log=lambda _: None)
    assert out["failed"] == [] and out["stopped_at"] is None
    assert _verdicts(case) == {"01_hash": "pass", "02_report": "pass"}
    assert (case.reports / "report.html").is_file()
    assert case.verify_custody() == []
    agents = (case.root / "AGENTS.md").read_text(encoding="utf-8")
    assert "`prova/01_hash`: pass" in agents
    assert (case.playbook_dir / "prova" / "playbook.json").is_file()


def test_failure_stops_the_run_and_marks_the_rest_skipped(tmp_path):
    pb = _pb(tmp_path, [{"id": "01_yara", "module": "yara", "params": {"target": str(tmp_path), "rules": str(tmp_path / "no")}},
                        {"id": "02_report", "module": "report"}])
    case = _case(tmp_path)
    out = playbook.run_playbook(case, pb, log=lambda _: None)
    assert out["failed"] == ["01_yara"] and out["stopped_at"] == "01_yara"
    v = _verdicts(case)
    assert v["01_yara"].startswith("fail: nessuna regola")
    assert v["02_report"] == "skipped: playbook fermato alla fase 01_yara"
    assert not (case.reports / "report.html").exists()
    assert case.verify_custody() == []


def test_on_fail_continue_runs_the_next_stage(tmp_path):
    pb = _pb(tmp_path, [{"id": "01_yara", "module": "yara", "on_fail": "continue",
                         "params": {"target": str(tmp_path), "rules": str(tmp_path / "no")}},
                        {"id": "02_report", "module": "report"}])
    case = _case(tmp_path)
    out = playbook.run_playbook(case, pb, log=lambda _: None)
    assert out["failed"] == ["01_yara"] and out["stopped_at"] is None
    assert _verdicts(case)["02_report"] == "pass"


def test_optional_step_is_skipped_for_expected_errors_only(tmp_path, monkeypatch):
    pb = _pb(tmp_path, [{"id": "01_yara", "module": "yara", "optional": True,
                         "params": {"target": str(tmp_path), "rules": str(tmp_path / "no")}},
                        {"id": "02_osq", "module": "osquery", "optional": True}])
    case = _case(tmp_path)

    def boom(case, emit):
        raise ValueError("bug imprevisto")

    monkeypatch.setitem(steps.STEPS, "osquery", boom)
    out = playbook.run_playbook(case, pb, log=lambda _: None)
    v = _verdicts(case)
    assert v["01_yara"].startswith("skipped:")
    assert v["02_osq"] == "fail: ValueError: bug imprevisto"  # un bug non si nasconde dietro "optional"
    assert out["failed"] == ["02_osq"]


def test_severity_gate_fails_the_stage(tmp_path):
    alert = tmp_path / "alert.txt"
    alert.write_text("beacon verso 203.0.113.66\n")
    lst = tmp_path / "ioc.txt"
    lst.write_text("203.0.113.66\n")
    pb = _pb(tmp_path, [{"id": "01_ioc", "module": "ioc", "on_fail": "continue",
                         "params": {"files": [str(alert)], "ioc_list": str(lst)},
                         "check": {"fail_on_severity": "high"}},
                        {"id": "02_ioc_ok", "module": "ioc", "params": {"files": [str(alert)]},
                         "check": {"fail_on_severity": "high"}}])
    case = _case(tmp_path)
    playbook.run_playbook(case, pb, log=lambda _: None)
    v = _verdicts(case)
    assert v["01_ioc"] == "fail: 1 rilevamenti di severita' high o superiore"
    assert v["02_ioc_ok"] == "pass"  # senza lista non ci sono corrispondenze


def test_pending_is_visible_on_disk_before_a_stage_runs(tmp_path, monkeypatch):
    seen = {}
    pb = _pb(tmp_path, [{"id": "01_a", "module": "osquery"}, {"id": "02_b", "module": "report"}])
    case = _case(tmp_path)

    def spy(case, emit):
        seen.update(_verdicts(case))

    monkeypatch.setitem(steps.STEPS, "osquery", spy)
    playbook.run_playbook(case, pb, log=lambda _: None)
    assert seen == {"01_a": "pending", "02_b": "pending"}
