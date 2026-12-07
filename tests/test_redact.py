import json

import pytest

from defensive_tool.cli import main
from defensive_tool.core import redact
from defensive_tool.core.case import Case
from defensive_tool.core.findings import Finding
from defensive_tool.core.report import build_report

SECRETS = [
    "Sup3rS3cret", "hunter2pass", "AKIAABCDEFGHIJKLMNOP", "p4ssw0rd!", "k-123456",
    "abcdef1234567890abcdef", "b3BlbnNzaC1rZXktdjEAAAAA", "ghp_" + "a" * 36,
]
SAMPLE = """\
mysql -u root -pSup3rS3cret db
curl -H "Authorization: Bearer abcdef1234567890abcdef" https://x.example
git clone https://deploy:hunter2pass@git.example/repo.git
config: {"password": "p4ssw0rd!", "api_key": "k-123456"}
export AWS_KEY=AKIAABCDEFGHIJKLMNOP and GH=ghp_""" + "a" * 36 + """
Failed password for root from 1.2.3.4 port 22 ssh2
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAA
-----END OPENSSH PRIVATE KEY-----
"""


def test_every_secret_kind_is_found_and_removed():
    clean, n = redact.redact_text(SAMPLE, [])
    assert n >= 8
    for secret in SECRETS:
        assert secret not in clean
    assert redact.scan_text(clean, []) == []  # la copia redatta non contiene piu' nulla da trovare
    assert "root from 1.2.3.4" in clean  # il testo normale resta intatto
    assert "mysql -u root -p" + redact.TOKEN in clean


def test_ordinary_text_is_not_flagged():
    text = "Accepted password for alice from 10.0.0.1\nthe token bucket algorithm\nauthorization failed\n"
    assert redact.scan_text(text, []) == []


def test_escaped_quotes_in_json_and_html():
    for text in ['{\\"password\\": \\"p4ssw0rd!\\"}', "&quot;password&quot;: &quot;p4ssw0rd!&quot;",
                 '\\&quot;api_key\\&quot;: \\&quot;k-123456\\&quot;']:
        clean, n = redact.redact_text(text, [])
        assert n == 1 and "p4ssw0rd" not in clean and "k-123456" not in clean, text


def test_keep_out_is_whole_word_and_case_insensitive(tmp_path):
    lst = tmp_path / "keep.txt"
    lst.write_text("# clienti\nAcme Corp   # commento\n\nsrv-int-01\n", encoding="utf-8")
    patterns = redact.load_keep_out(lst)
    clean, n = redact.redact_text("per ACME corp e srv-int-01; non Acme Corporation, non xsrv-int-012", patterns)
    assert n == 2
    assert "Acme Corporation" in clean and "xsrv-int-012" in clean
    assert "ACME" not in clean


def _case_with_secrets(tmp_path):
    case = Case(tmp_path / "caso", name="t", analyst="a")
    case.save_artifact("demo", {}, [Finding("demo", "high", "Processo", "mysql -pSup3rS3cret db",
                                            {"cmdline": SAMPLE})])
    build_report(case)
    return case


def test_check_and_write_on_a_case(tmp_path):
    case = _case_with_secrets(tmp_path)
    res = redact.check_case(case)
    assert res["hits"] and {h["file"].split("/")[-1].split("\\")[-1] for h in res["hits"]} == {"report.html", "report.json"}
    assert not (case.root / "redacted").exists()  # il solo controllo non scrive nulla

    out = redact.write_redacted(case)
    assert out["remaining"] == [] and out["replacements"] > 0
    for p in (case.root / "redacted" / "reports").iterdir():
        text = p.read_text(encoding="utf-8")
        assert not any(s in text for s in SECRETS)
    json.loads((case.root / "redacted" / "reports" / "report.json").read_text(encoding="utf-8"))
    assert case.verify_custody() == []  # le copie sono registrate nella custodia


def test_all_flag_includes_artifacts(tmp_path):
    case = _case_with_secrets(tmp_path)
    default = redact.check_case(case)["files"]
    wider = redact.check_case(case, include_all=True)["files"]
    assert wider > default


def test_cli_never_prints_the_secret_values(tmp_path, capsys):
    case = _case_with_secrets(tmp_path)
    assert main(["redact", "--case", str(case.root)]) == 1
    out = capsys.readouterr().out
    assert "corrispondenze" in out and not any(s in out for s in SECRETS)
    assert main(["redact", "--case", str(case.root), "--write"]) == 0
    assert main(["redact", "--case", str(tmp_path / "non-esiste")]) == 1
