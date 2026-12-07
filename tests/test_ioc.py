from defensive_tool.modules.ioc import extract_iocs, load_ioc_list, match_iocs, refang, scan_text_sources

SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def test_refang():
    assert refang("hxxps://evil[.]com/a") == "https://evil.com/a"
    assert refang("10[.]0[.]0[.]1") == "10.0.0.1"


def test_extract_basic_types():
    text = f"""
    Connessione verso 8.8.8.8 e 192.168.1.10, scaricato hxxp://bad[.]example.org/x.ps1
    hash {SHA256} contatto attacker@evil-mail.com file dropper.exe
    """
    iocs = extract_iocs(text)
    assert iocs["ipv4"] == ["8.8.8.8"]  # gli IP privati sono esclusi di default
    assert "http://bad.example.org/x.ps1" in iocs["url"]
    assert iocs["sha256"] == [SHA256]
    assert "md5" not in iocs and "sha1" not in iocs  # nessun falso hash dentro lo SHA-256
    assert "bad.example.org" in iocs["domain"]
    assert "dropper.exe" not in iocs.get("domain", [])
    assert "attacker@evil-mail.com" in iocs["email"]


def test_extract_private_when_requested():
    assert "192.168.1.10" in extract_iocs("ip 192.168.1.10", include_private=True)["ipv4"]


def test_match_list(tmp_path):
    lst = tmp_path / "iocs.txt"
    lst.write_text("# commento\nevil[.]example\n203.0.113.66\n", encoding="utf-8")
    known = load_ioc_list(lst)
    hits = match_iocs(extract_iocs("visit https://evil.example/login", include_private=True), known)
    assert ("url_host", "https://evil.example/login") in hits


def test_scan_matches_documentation_ip(tmp_path):
    log = tmp_path / "fw.log"
    log.write_text("DENY 10.0.0.5 -> 203.0.113.66:4444\n", encoding="utf-8")
    lst = tmp_path / "iocs.txt"
    lst.write_text("203.0.113.66\n", encoding="utf-8")
    _, findings = scan_text_sources([log], load_ioc_list(lst))
    assert any(f.severity == "high" and "203.0.113.66" in f.title for f in findings)
