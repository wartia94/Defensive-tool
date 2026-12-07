#!/usr/bin/env python3
"""Misura quante regole scattano su log EVTX *puliti* (ogni rilevamento e' un falso positivo o un'attivita' legittima).

Uso:
    python scripts/measure_false_positives.py <cartella con .evtx> --sigma <regole Sigma> [--min-level medium] [--json out.json]

Log di riferimento consigliati: i rilasci di https://github.com/NextronSystems/evtx-baseline (installazioni di
software e uso normale su Windows 10/11 e Server 2022). Serve molto tempo: circa 2 MB/s di log.
"""
import argparse
import collections
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from defensive_tool.core import sigma  # noqa: E402
from defensive_tool.modules import sigma_scan, winevents  # noqa: E402

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4, "info": 4}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", type=Path, help="cartella con i file .evtx puliti")
    ap.add_argument("--sigma", type=Path, help="cartella o file con le regole Sigma (opzionale)")
    ap.add_argument("--min-level", default="medium", choices=["info", "low", "medium", "high", "critical"])
    ap.add_argument("--json", type=Path, help="scrive il dettaglio in questo file")
    args = ap.parse_args()

    rules = sigma.load_rules(args.sigma, min_level=args.min_level) if args.sigma else None
    if rules is not None:
        print(f"regole Sigma caricate: {len(rules.rules)}; saltate: {len(rules.skipped)}")
    sig = collections.defaultdict(lambda: {"count": 0, "level": "", "files": set(), "sample": ""})
    nat = collections.defaultdict(lambda: {"count": 0, "sev": "", "files": set()})
    files = sorted(args.logs.rglob("*.evtx"))
    t0 = time.time()
    for f in files:
        if rules is not None:
            try:
                _, findings = sigma_scan.analyze(f, rules)
            except Exception as e:  # file illeggibile: si segnala e si prosegue
                print("ERRORE", f.name, e)
                findings = []
            for fd in findings:
                if "rule_id" in fd.evidence:
                    h = sig[(fd.evidence["rule_id"], fd.title)]
                    h["count"] += fd.evidence.get("count", 1)
                    h["level"] = fd.evidence.get("level", fd.severity)
                    h["files"].add(f.name)
                    h["sample"] = h["sample"] or fd.detail[:200]
        try:
            _, findings = winevents.analyze(f)
        except Exception as e:
            print("ERRORE nativo", f.name, e)
            continue
        for fd in findings:
            if fd.severity != "info":
                n = nat[fd.title]
                n["count"] += fd.evidence.get("count", 1)
                n["sev"] = fd.severity
                n["files"].add(f.name)
    print(f"{len(files)} file in {time.time() - t0:.0f}s")
    if rules is not None:
        print(f"\n== Sigma: {len(sig)} regole scattate")
        for (_rid, title), v in sorted(sig.items(), key=lambda kv: (ORDER.get(kv[1]["level"], 9), -kv[1]["count"])):
            print(f"[{v['level']:<8}] x{v['count']:<6} {title} ({len(v['files'])} file)")
    print(f"\n== Regole native: {len(nat)} tipi di rilevamento")
    for title, v in sorted(nat.items(), key=lambda kv: (ORDER.get(kv[1]["sev"], 9), -kv[1]["count"])):
        print(f"[{v['sev']:<8}] x{v['count']:<6} {title} ({len(v['files'])} file)")
    if args.json:
        args.json.write_text(json.dumps({
            "sigma": [{"rule_id": k[0], "title": k[1], "count": v["count"], "level": v["level"],
                       "files": sorted(v["files"])[:5], "sample": v["sample"]} for k, v in sig.items()],
            "native": [{"title": t, "count": v["count"], "sev": v["sev"], "files": sorted(v["files"])[:5]}
                       for t, v in nat.items()]}, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
