"""Test dei wrapper con finti eseguibili: verificano argomenti passati e parsing dell'output."""

import json
import os
import stat
import sys

import pytest

from defensive_tool.core.case import Case
from defensive_tool.modules import integrations as ig

pytestmark = pytest.mark.skipif(os.name == "nt", reason="gli stub usano script POSIX")


def _stub(bin_dir, name, body):
    path = bin_dir / name
    path.write_text(f"#!{sys.executable}\nimport sys, json, pathlib\nargs = sys.argv[1:]\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))
    return bin_dir, Case(tmp_path / "case")


def test_missing_tool_message(env):
    _, case = env
    with pytest.raises(RuntimeError, match="hayabusa non trovato"):
        ig.run_hayabusa(case, case.root)


def test_hayabusa(env):
    bin_dir, case = env
    _stub(bin_dir, "hayabusa", """
assert args[0] == "csv-timeline" and "-w" in args and "-d" in args
out = pathlib.Path(args[args.index("-o") + 1])
out.write_text("Timestamp,RuleTitle,Level,Computer\\n"
               "2026-12-01,Mimikatz Use,crit,PC1\\n2026-12-01,Mimikatz Use,crit,PC1\\n"
               "2026-12-01,Logon,info,PC1\\n2026-12-01,Defender Disabled,high,PC2\\n")
""")
    data, findings = ig.run_hayabusa(case, case.root)
    assert data["rows"] == 4
    by_title = {f.title: f for f in findings}
    assert by_title["Hayabusa: Mimikatz Use"].severity == "critical"
    assert by_title["Hayabusa: Mimikatz Use"].evidence["count"] == 2
    assert "Hayabusa: Logon" not in by_title  # gli eventi informativi restano nel CSV
    assert case.verify_custody() == []


def test_chainsaw(env):
    bin_dir, case = env
    _stub(bin_dir, "chainsaw", """
assert args[0] == "hunt" and "--mapping" in args and "--json" in args
out = pathlib.Path(args[args.index("-o") + 1])
out.write_text(json.dumps([{"name": "Security Log Cleared", "level": "high"},
                           {"name": "Security Log Cleared", "level": "high"}]))
""")
    data, findings = ig.run_chainsaw(case, case.root, case.root, case.root / "m.yml")
    assert data["detections"] == 2
    assert findings[0].severity == "high" and findings[0].evidence["count"] == 2


def test_volatility_malfind(env):
    bin_dir, case = env
    image = case.root / "mem.raw"
    image.write_bytes(b"\x00" * 16)
    _stub(bin_dir, "vol", """
assert "-r" in args and args[args.index("-r") + 1] == "json"
plugin = args[-1]
rows = [{"PID": 666, "Process": "evil.exe"}] if plugin.endswith("malfind") else [{"PID": 4}]
print(json.dumps(rows))
""")
    data, findings = ig.run_volatility(case, image, ["windows.pslist", "windows.malfind"])
    assert data["windows.pslist"]["rows"] == 1
    assert any(f.severity == "high" and "malfind" in f.title for f in findings)


def test_failed_tool_is_reported(env):
    bin_dir, case = env
    _stub(bin_dir, "osqueryi", "sys.stderr.write('boom'); sys.exit(1)")
    _, findings = ig.run_osquery(case, {"q": "select 1;"})
    assert findings and findings[0].severity == "info" and "non riuscita" in findings[0].title
