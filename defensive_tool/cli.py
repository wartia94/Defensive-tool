"""Interfaccia a riga di comando: `dtool <comando> [opzioni]`."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__
from .core.case import Case
from .core.findings import Finding, severity_rank
from .core.report import build_report

SEV_ICON = {"critical": "[CRIT]", "high": "[HIGH]", "medium": "[MED ]", "low": "[LOW ]", "info": "[INFO]"}


def _default_case_dir() -> Path:
    return Path("cases") / datetime.now(timezone.utc).strftime("case_%Y%m%dT%H%M%SZ")


def _open_case(args: argparse.Namespace) -> Case:
    root = Path(args.case) if args.case else _default_case_dir()
    case = Case(root, name=args.case_name, analyst=args.analyst)
    print(f"Caso: {case.root}")
    return case


def _print_findings(findings: Sequence[Finding], min_level: str = "low") -> None:
    shown = [f for f in findings if severity_rank(f.severity) >= severity_rank(min_level)]
    shown.sort(key=lambda f: severity_rank(f.severity), reverse=True)
    for f in shown:
        print(f"  {SEV_ICON[f.severity]} {f.module}: {f.title}")
        if f.detail:
            print(f"         {f.detail}")
    hidden = len(findings) - len(shown)
    print(f"  {len(shown)} rilevamenti mostrati" + (f", {hidden} informativi nel report" if hidden else ""))


def _finish(case: Case, module: str, data, findings: List[Finding], quiet: bool = False) -> None:
    path = case.save_artifact(module, data, findings)
    if not quiet:
        _print_findings(findings)
    print(f"  Artefatto: {path}")


# --- comandi -----------------------------------------------------------------
def cmd_tools(args: argparse.Namespace) -> int:
    from .modules.integrations import check_tools

    try:
        import yara  # noqa: F401
        yara_py = True
    except ImportError:
        yara_py = False
    for t in check_tools():
        state = "OK      " if t["path"] else "MANCANTE"
        print(f"{state} {t['tool']:<12} {t['purpose']:<35} {t['path'] or t['url']}")
    print(f"{'OK      ' if yara_py else 'MANCANTE'} {'yara-python':<12} {'Motore YARA integrato':<35} "
          f"{'' if yara_py else 'pip install yara-python'}")
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    from .modules.persistence import run_persistence
    from .modules.triage import run_triage

    case = _open_case(args)
    print("Triage live: sistema, processi, connessioni...")
    data, findings = run_triage(hash_executables=args.hash_exe)
    _finish(case, "triage", data, findings)
    if not args.no_persistence:
        print("Persistenze...")
        pdata, pfind = run_persistence(recent_days=args.recent_days)
        _finish(case, "persistence", pdata, pfind)
    if args.report:
        paths = build_report(case)
        print(f"Report: {paths['html']}")
    return 0


def cmd_persistence(args: argparse.Namespace) -> int:
    from .modules.persistence import run_persistence

    case = _open_case(args)
    data, findings = run_persistence(recent_days=args.recent_days)
    _finish(case, "persistence", data, findings)
    return 0


def cmd_hash(args: argparse.Namespace) -> int:
    from .modules.hashing import hash_tree, write_manifest

    case = _open_case(args)
    entries = []
    for target in args.paths:
        entries.extend(hash_tree(Path(target), max_size=args.max_size))
    manifest = write_manifest(entries, case.external_dir("hashes") / "manifest.json")
    case.register_file(manifest, action="hash_manifest", targets=args.paths, files=len(entries))
    errors = [e for e in entries if "error" in e]
    findings = [Finding("hashing", "info", f"Calcolati gli hash di {len(entries)} file",
                        f"Manifest: {manifest}")]
    if errors:
        findings.append(Finding("hashing", "info", f"{len(errors)} file non leggibili", "", {"errors": errors[:50]}))
    _finish(case, "hashing", {"manifest": str(manifest), "files": len(entries)}, findings)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    from .modules.hashing import verify_manifest

    if args.manifest:
        problems = verify_manifest(Path(args.manifest))
    else:
        problems = Case(Path(args.case)).verify_custody()
    if not problems:
        print("Integrita' verificata: nessuna differenza.")
        return 0
    for p in problems:
        print(f"ATTENZIONE {p['problem']}: {p['path']}")
    return 2


def cmd_logs(args: argparse.Namespace) -> int:
    from .modules.logs import analyze_auth, default_auth_logs, read_lines

    paths = [Path(p) for p in args.files] or default_auth_logs()
    if not paths:
        print("Nessun log indicato e nessun auth.log/secure trovato in /var/log.", file=sys.stderr)
        return 1
    case = _open_case(args)
    for p in paths:
        if p.is_file():
            case.register_file(p, action="evidence_hashed", kind="log")
    data, findings = analyze_auth(read_lines(paths), brute_threshold=args.threshold)
    data["files"] = [str(p) for p in paths]
    _finish(case, "logs_auth", data, findings)
    return 0


def cmd_ioc(args: argparse.Namespace) -> int:
    from .modules.ioc import enrich, load_ioc_list, scan_text_sources

    case = _open_case(args)
    known = load_ioc_list(Path(args.list)) if args.list else None
    data, findings = scan_text_sources([Path(p) for p in args.files], known, include_private=args.private)
    if args.enrich:
        print("Arricchimento con i servizi di threat intelligence (puo' richiedere tempo)...")
        results, efind = enrich(data["iocs"], limit=args.limit)
        data["enrichment"] = results
        findings.extend(efind)
    if args.print:
        print(json.dumps(data["iocs"], indent=2))
    _finish(case, "ioc", data, findings)
    return 0


def cmd_yara(args: argparse.Namespace) -> int:
    from .modules.yara_scan import scan

    case = _open_case(args)
    data, findings = scan(Path(args.target), Path(args.rules), max_size=args.max_size)
    _finish(case, "yara", data, findings)
    return 0


def cmd_evtx(args: argparse.Namespace) -> int:
    from .modules import integrations as ig

    case = _open_case(args)
    if args.engine in ("hayabusa", "both"):
        print("Hayabusa...")
        data, findings = ig.run_hayabusa(case, Path(args.path))
        _finish(case, "hayabusa", data, findings)
    if args.engine in ("chainsaw", "both"):
        if not args.sigma or not args.mapping:
            print("Chainsaw richiede --sigma e --mapping.", file=sys.stderr)
            return 1
        print("Chainsaw...")
        data, findings = ig.run_chainsaw(case, Path(args.path), Path(args.sigma), Path(args.mapping),
                                         Path(args.rules) if args.rules else None)
        _finish(case, "chainsaw", data, findings)
    return 0


def cmd_memory(args: argparse.Namespace) -> int:
    from .modules import integrations as ig

    case = _open_case(args)
    plugins = args.plugins or ig.DEFAULT_VOL_PLUGINS[args.os]
    print(f"Volatility 3: {', '.join(plugins)}")
    data, findings = ig.run_volatility(case, Path(args.image), plugins,
                                       Path(args.symbols) if args.symbols else None)
    _finish(case, "volatility3", data, findings)
    return 0


def cmd_timeline(args: argparse.Namespace) -> int:
    from .modules import integrations as ig

    case = _open_case(args)
    if args.engine == "plaso":
        data, findings = ig.run_plaso(case, Path(args.source))
        _finish(case, "plaso", data, findings)
    else:
        data, findings = ig.run_fls_bodyfile(case, Path(args.source), args.offset)
        _finish(case, "sleuthkit", data, findings)
    return 0


def cmd_osquery(args: argparse.Namespace) -> int:
    from .modules import integrations as ig

    case = _open_case(args)
    data, findings = ig.run_osquery(case)
    _finish(case, "osquery", data, findings)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    case = Case(Path(args.case))
    paths = build_report(case)
    print(f"Report HTML: {paths['html']}\nReport JSON: {paths['json']}")
    return 0


# --- parser ------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dtool",
        description="Defensive-tool: triage, analisi forense e automazione per il blue team.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--case", help="cartella del caso (creata se non esiste; default: cases/case_<data>)")
    common.add_argument("--case-name", help="nome leggibile del caso")
    common.add_argument("--analyst", help="nome dell'analista per la catena di custodia")

    sub = parser.add_subparsers(dest="command", required=True, metavar="comando")

    p = sub.add_parser("tools", help="verifica quali tool esterni sono installati")
    p.set_defaults(func=cmd_tools)

    p = sub.add_parser("triage", parents=[common], help="triage live dell'host (processi, rete, persistenze)")
    p.add_argument("--hash-exe", action="store_true", help="calcola lo SHA-256 degli eseguibili dei processi")
    p.add_argument("--no-persistence", action="store_true", help="salta l'enumerazione delle persistenze")
    p.add_argument("--recent-days", type=int, default=7, help="giorni per segnalare persistenze modificate di recente")
    p.add_argument("--report", action="store_true", help="genera subito il report HTML")
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("persistence", parents=[common], help="solo enumerazione delle persistenze")
    p.add_argument("--recent-days", type=int, default=7)
    p.set_defaults(func=cmd_persistence)

    p = sub.add_parser("hash", parents=[common], help="hash MD5/SHA1/SHA256 di file o cartelle con manifest")
    p.add_argument("paths", nargs="+")
    p.add_argument("--max-size", type=int, default=None, help="salta i file piu' grandi di N byte")
    p.set_defaults(func=cmd_hash)

    p = sub.add_parser("verify", help="verifica un manifest di hash o la catena di custodia di un caso")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--manifest")
    g.add_argument("--case")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("logs", parents=[common], help="analisi log di autenticazione Linux/macOS (SSH, sudo)")
    p.add_argument("files", nargs="*", help="file di log (anche .gz); default: /var/log/auth.log* e secure*")
    p.add_argument("--threshold", type=int, default=10, help="tentativi falliti per segnalare brute force")
    p.set_defaults(func=cmd_logs)

    p = sub.add_parser("ioc", parents=[common], help="estrai IOC da file, confrontali con una lista, arricchiscili")
    p.add_argument("files", nargs="+")
    p.add_argument("--list", help="file con IOC noti, uno per riga")
    p.add_argument("--enrich", action="store_true", help="interroga VirusTotal/AbuseIPDB (chiavi API da variabili d'ambiente)")
    p.add_argument("--limit", type=int, default=25, help="massimo IOC da arricchire")
    p.add_argument("--private", action="store_true", help="includi IP privati")
    p.add_argument("--print", action="store_true", help="stampa gli IOC estratti in JSON")
    p.set_defaults(func=cmd_ioc)

    p = sub.add_parser("yara", parents=[common], help="scansione YARA di file o cartelle")
    p.add_argument("target")
    p.add_argument("--rules", required=True, help="file .yar o cartella di regole")
    p.add_argument("--max-size", type=int, default=100 * 1024 * 1024)
    p.set_defaults(func=cmd_yara)

    p = sub.add_parser("evtx", parents=[common], help="hunting su log Windows EVTX con Hayabusa e/o Chainsaw")
    p.add_argument("path", help="file .evtx o cartella (es. C:\\Windows\\System32\\winevt\\Logs)")
    p.add_argument("--engine", choices=["hayabusa", "chainsaw", "both"], default="hayabusa")
    p.add_argument("--sigma", help="cartella regole Sigma (Chainsaw)")
    p.add_argument("--mapping", help="mapping Chainsaw, es. mappings/sigma-event-logs-all.yml")
    p.add_argument("--rules", help="cartella regole Chainsaw (opzionale)")
    p.set_defaults(func=cmd_evtx)

    p = sub.add_parser("memory", parents=[common], help="analisi di un dump di memoria con Volatility 3")
    p.add_argument("image")
    p.add_argument("--os", choices=["windows", "linux", "mac"], default="windows")
    p.add_argument("--plugins", nargs="+", help="plugin da eseguire (default: set di triage per l'OS)")
    p.add_argument("--symbols", help="cartella simboli Volatility")
    p.set_defaults(func=cmd_memory)

    p = sub.add_parser("timeline", parents=[common], help="super-timeline (Plaso) o bodyfile (Sleuth Kit)")
    p.add_argument("source", help="immagine disco, cartella o file")
    p.add_argument("--engine", choices=["plaso", "sleuthkit"], default="plaso")
    p.add_argument("--offset", type=int, help="offset della partizione in settori (Sleuth Kit)")
    p.set_defaults(func=cmd_timeline)

    p = sub.add_parser("osquery", parents=[common], help="esegue un pacchetto di query osquery di triage")
    p.set_defaults(func=cmd_osquery)

    p = sub.add_parser("report", help="genera il report HTML/JSON di un caso")
    p.add_argument("--case", required=True)
    p.set_defaults(func=cmd_report)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (RuntimeError, FileNotFoundError) as exc:
        print(f"Errore: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrotto.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
