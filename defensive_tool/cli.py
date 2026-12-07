"""Interfaccia a riga di comando: `dtool <comando> [opzioni]`."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__, playbook, steps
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
def _emit(case: Case):
    """Callback dei passi: salva l'artefatto e stampa i rilevamenti."""
    def emit(module: str, data, findings: List[Finding]) -> None:
        _finish(case, module, data, list(findings))
    return emit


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
    case = _open_case(args)
    emit = _emit(case)
    print("Triage live: sistema, processi, connessioni...")
    steps.run_triage(case, emit, hash_exe=args.hash_exe)
    if not args.no_persistence:
        print("Persistenze...")
        steps.run_persistence(case, emit, recent_days=args.recent_days)
    if args.report:
        paths = build_report(case)
        print(f"Report: {paths['html']}")
    return 0


def cmd_persistence(args: argparse.Namespace) -> int:
    case = _open_case(args)
    steps.run_persistence(case, _emit(case), recent_days=args.recent_days)
    return 0


def cmd_hash(args: argparse.Namespace) -> int:
    case = _open_case(args)
    steps.run_hash(case, _emit(case), args.paths, max_size=args.max_size)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    from .core.evidence import verify_citations
    from .modules.hashing import verify_manifest

    if args.manifest:
        problems = verify_manifest(Path(args.manifest))
        mismatched: List[dict] = []
    else:
        case = Case.open_existing(Path(args.case))
        problems = case.verify_custody()
        cites = verify_citations(case)
        mismatched = cites["mismatched"]
        print(f"Citazioni delle prove: {cites['verified']}/{cites['checked']} verificate")
        sources = sorted({u["file"] for u in cites["unverifiable"]})
        if sources:
            print(f"  {len(cites['unverifiable'])} non verificabili (sorgente assente o illeggibile): "
                  + ", ".join(sources[:5]) + (" ..." if len(sources) > 5 else ""))
    for p in problems:
        print(f"ATTENZIONE {p['problem']}: {p['path']}")
    for m in mismatched:
        print(f"ATTENZIONE citazione non trovata in {m['file']}: {m['text'][:80]} "
              f"(rilevamento: {m['finding']})")
    if not problems and not mismatched:
        print("Integrita' verificata: nessuna differenza.")
        return 0
    return 2


def cmd_logs(args: argparse.Namespace) -> int:
    case = _open_case(args)
    steps.run_logs(case, _emit(case), files=args.files, threshold=args.threshold)
    return 0


def cmd_ioc(args: argparse.Namespace) -> int:
    case = _open_case(args)
    if args.enrich:
        print("Arricchimento con i servizi di threat intelligence (puo' richiedere tempo)...")
    iocs = steps.run_ioc(case, _emit(case), files=args.files, ioc_list=args.list, enrich=args.enrich,
                         limit=args.limit, private=args.private)
    if args.print:
        print(json.dumps(iocs, indent=2))
    return 0


def cmd_yara(args: argparse.Namespace) -> int:
    case = _open_case(args)
    steps.run_yara(case, _emit(case), args.target, args.rules, max_size=args.max_size)
    return 0


def cmd_evtx(args: argparse.Namespace) -> int:
    case = _open_case(args)
    steps.run_evtx(case, _emit(case), args.path, engine=args.engine, sigma=args.sigma,
                   mapping=args.mapping, rules=args.rules,
                   bruteforce_threshold=args.bruteforce_threshold, min_level=args.min_level)
    return 0


def cmd_memory(args: argparse.Namespace) -> int:
    case = _open_case(args)
    steps.run_memory(case, _emit(case), args.image, os=args.os, plugins=args.plugins, symbols=args.symbols)
    return 0


def cmd_timeline(args: argparse.Namespace) -> int:
    case = _open_case(args)
    steps.run_timeline(case, _emit(case), args.source, engine=args.engine, offset=args.offset)
    return 0


def cmd_osquery(args: argparse.Namespace) -> int:
    case = _open_case(args)
    steps.run_osquery(case, _emit(case))
    return 0


def cmd_graph(args: argparse.Namespace) -> int:
    from .core.graph import run_graph

    case = Case.open_existing(Path(args.case))
    graph, findings, paths = run_graph(case)
    st = graph["stats"]
    print(f"Grafo: {st['nodes_shown']}/{st['nodes_total']} nodi, {st['edges']} archi, "
          f"{st['correlations']} correlazioni fra moduli")
    for f in findings[:10]:
        print(f"  [{f.severity.upper():8}] {f.title}")
    print(f"Pagina HTML: {paths['html']}\nDati JSON:   {paths['json']}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    case = Case.open_existing(Path(args.case))
    paths = build_report(case)
    print(f"Report HTML: {paths['html']}\nReport JSON: {paths['json']}")
    return 0


def cmd_redact(args: argparse.Namespace) -> int:
    from .core import redact

    case = Case.open_existing(Path(args.case))
    keep_out = Path(args.keep_out) if args.keep_out else None
    if args.write:
        res = redact.write_redacted(case, keep_out, include_all=args.all)
        print(f"Copie redatte in {res['folder']}: {len(res['written'])} file, {res['replacements']} sostituzioni.")
        for s in res["skipped"]:
            print(f"  non copiato (binario o troppo grande): {s}")
        if res["remaining"]:
            print("ATTENZIONE: la nuova scansione trova ancora corrispondenze:")
            for h in res["remaining"]:
                print(f"  {h['file']}:{h['line']}  {h['kind']}")
            return 1
        print("Nuova scansione delle copie: nessuna corrispondenza. Rileggerle comunque prima di inviarle.")
        return 0
    res = redact.check_case(case, keep_out, include_all=args.all)
    print(f"{res['files']} file controllati.")
    for s in res["skipped"]:
        print(f"  saltato (binario o troppo grande): {s}")
    if not res["hits"]:
        print("Nessun segreto o frase riservata trovata.")
        return 0
    for h in res["hits"]:
        print(f"  {h['file']}:{h['line']}  {h['kind']}")
    print(f"{len(res['hits'])} corrispondenze (i valori non vengono mostrati). "
          f"Usare --write per creare copie redatte.")
    return 1


def _parse_vars(items: Sequence[str]) -> dict:
    out = {}
    for item in items or []:
        if "=" not in item:
            raise playbook.PlaybookError([f"--var va scritto nome=valore (ricevuto: {item})"])
        k, v = item.split("=", 1)
        out[k.strip()] = v
    return out


def cmd_playbook(args: argparse.Namespace) -> int:
    if args.action == "list":
        for name in playbook.builtin_names():
            pb = playbook.load_playbook(name)
            req = [k for k, v in (pb.get("vars") or {}).items() if v is None]
            print(f"{name:<18} {pb.get('description', '')}")
            print(f"{'':<18} fasi: {', '.join(s['id'] for s in pb['steps'])}"
                  + (f"; variabili obbligatorie: {', '.join(req)}" if req else ""))
        return 0
    pb = playbook.load_playbook(args.playbook)
    variables = _parse_vars(args.var)
    resolved = playbook.resolve(pb, variables)
    if args.action == "validate":
        print(f"Playbook valido: {pb['name']}, {len(resolved)} fasi.")
        for s in resolved:
            print(f"  {s['id']:<18} {s['module']:<12} {'(opzionale) ' if s.get('optional') else ''}{s.get('title', '')}")
        return 0
    case = _open_case(args)
    summary = playbook.run_playbook(case, pb, variables)
    print("\nRiepilogo:")
    for r in summary["results"]:
        print(f"  [{r['status'].upper():<7}] {r['id']:<18} {r['findings']} rilevamenti"
              + (f" - {r['reason']}" if r["reason"] else ""))
    if summary["failed"]:
        print(f"Fase fallita: {', '.join(summary['failed'])}. Dettagli in playbook/{pb['name']}/<fase>/check.md")
        return 3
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

    p = sub.add_parser("evtx", parents=[common], help="analisi dei log Windows EVTX: parser nativo, Hayabusa e/o Chainsaw")
    p.add_argument("path", help="file .evtx o cartella (es. C:\\Windows\\System32\\winevt\\Logs)")
    p.add_argument("--engine", choices=["native", "sigma", "hayabusa", "chainsaw", "both"], default="native",
                   help="native = regole integrate (default); sigma = motore Sigma nativo con --sigma; both = hayabusa + chainsaw")
    p.add_argument("--min-level", choices=["info", "low", "medium", "high", "critical"], default="info",
                   help="livello minimo delle regole Sigma da applicare (engine sigma)")
    p.add_argument("--bruteforce-threshold", type=int, default=10,
                   help="accessi falliti dallo stesso IP oltre i quali segnalare un brute force (solo native)")
    p.add_argument("--sigma", help="cartella o file di regole Sigma (engine sigma e chainsaw)")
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

    p = sub.add_parser("playbook", help="esegue sequenze di analisi con un controllo dopo ogni fase")
    psub = p.add_subparsers(dest="action", required=True, metavar="azione")
    psub.add_parser("list", help="elenca i playbook integrati").set_defaults(func=cmd_playbook)
    for action, helptext, parents in (("validate", "controlla un playbook senza eseguirlo", []),
                                      ("run", "esegue un playbook su un caso", [common])):
        pp = psub.add_parser(action, parents=parents, help=helptext)
        pp.add_argument("playbook", help="nome di un playbook integrato o percorso di un file .json")
        pp.add_argument("--var", action="append", default=[], metavar="NOME=VALORE",
                        help="valore di una variabile del playbook (ripetibile)")
        pp.set_defaults(func=cmd_playbook)

    p = sub.add_parser("redact", help="cerca segreti e frasi riservate nei report; --write crea copie redatte")
    p.add_argument("--case", required=True)
    p.add_argument("--keep-out", help="file con frasi da non lasciare uscire, una per riga")
    p.add_argument("--all", action="store_true", help="controlla anche artifacts/, external/ e playbook/")
    p.add_argument("--write", action="store_true", help="scrive copie redatte in <caso>/redacted/")
    p.set_defaults(func=cmd_redact)

    p = sub.add_parser("graph", help="grafo del caso: correla entita' (IP, utenti, file, hash) fra i moduli")
    p.add_argument("--case", required=True)
    p.set_defaults(func=cmd_graph)

    p = sub.add_parser("report", help="genera il report HTML/JSON di un caso")
    p.add_argument("--case", required=True)
    p.set_defaults(func=cmd_report)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except playbook.PlaybookError as exc:
        print("Playbook non valido:", file=sys.stderr)
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    except (RuntimeError, FileNotFoundError) as exc:
        print(f"Errore: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrotto.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
