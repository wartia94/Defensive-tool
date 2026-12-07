import json

from defensive_tool.core.case import Case
from defensive_tool.core.findings import Finding
from defensive_tool.core.report import build_report
from defensive_tool.modules.hashing import hash_file, hash_tree, verify_manifest, write_manifest


def test_hash_known_value(tmp_path):
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    h = hash_file(f)
    assert h["md5"] == "900150983cd24fb0d6963f7d28e17f72"
    assert h["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_manifest_detects_tampering(tmp_path):
    d = tmp_path / "evidence"
    d.mkdir()
    (d / "one.bin").write_bytes(b"1")
    (d / "two.bin").write_bytes(b"2")
    manifest = write_manifest(hash_tree(d), tmp_path / "manifest.json")
    assert verify_manifest(manifest) == []
    (d / "two.bin").write_bytes(b"modificato")
    (d / "one.bin").unlink()
    problems = {p["problem"] for p in verify_manifest(manifest)}
    assert problems == {"hash diverso", "mancante"}


def test_case_custody_and_report(tmp_path):
    case = Case(tmp_path / "caso1", name="Test", analyst="analista")
    art = case.save_artifact("demo", {"x": 1}, [
        Finding("demo", "high", "Qualcosa di <sospetto>", "dettaglio"),
        Finding("demo", "info", "Nota"),
    ])
    assert json.loads(art.read_text())["findings"][0]["severity"] == "high"
    assert case.verify_custody() == []

    paths = build_report(case)
    html = paths["html"].read_text(encoding="utf-8")
    assert "Qualcosa di &lt;sospetto&gt;" in html  # l'output e' sempre escapato
    summary = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert summary["findings_by_severity"]["high"] == 1

    # una manomissione dell'artefatto viene rilevata
    art.write_text("{}", encoding="utf-8")
    assert any(p["problem"] == "hash diverso" for p in case.verify_custody())

    # riaprire il caso conserva i metadati
    assert Case(tmp_path / "caso1").meta["case_id"] == case.meta["case_id"]
