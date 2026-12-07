"""Applica regole Sigma (motore nativo) ai file EVTX e produce rilevamenti citabili."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple

from ..core.evtx import EvtxEvent, EvtxStats, iter_events
from ..core.findings import Finding, cite_evtx, severity_rank
from ..core.sigma import Rule, RuleSet, evaluate
from .winevents import MAX_PROCESS_RECORDS, process_record

MODULE = "sigma"
MAX_FINDINGS = 300
SAMPLE_RECORDS = 20
SUMMARY_FIELDS = ("CommandLine", "ScriptBlockText", "Image", "NewProcessName", "TargetFilename", "TargetObject",
                  "ServiceName", "ImagePath", "QueryName", "DestinationIp", "SourceImage", "TaskName", "Payload")


def _summary(ev: EvtxEvent) -> str:
    for key in SUMMARY_FIELDS:
        value = ev.data.get(key)
        if value:
            text = " ".join(str(value).split())
            return f"{key}: {text[:160]}{'…' if len(text) > 160 else ''}"
    return f"EventID {ev.event_id} ({ev.channel})"


def analyze(path: Path, rules: RuleSet) -> Tuple[Dict[str, Any], List[Finding]]:
    path = Path(path).resolve()
    stats = EvtxStats()
    hits: Dict[str, List[EvtxEvent]] = defaultdict(list)
    by_rule: Dict[str, Rule] = {}
    processes: List[Dict[str, Any]] = []
    for ev in iter_events(path, stats):
        if len(processes) < MAX_PROCESS_RECORDS:
            proc = process_record(ev)
            if proc:
                processes.append(proc)
        for rule in evaluate(rules, ev):
            key = rule.id or rule.title
            by_rule[key] = rule
            hits[key].append(ev)
    findings: List[Finding] = []
    for key, evs in hits.items():
        rule = by_rule[key]
        first = evs[0]
        findings.append(Finding(MODULE, rule.level, f"Sigma: {rule.title}",
                                (f"{len(evs)} corrispondenze; la prima: " if len(evs) > 1 else "") + _summary(first), {
            "rule_id": rule.id, "level": rule.level, "tags": rule.tags[:12], "mitre": ", ".join(rule.mitre[:4]),
            "tactics": rule.tactics, "event_id": first.event_id, "count": len(evs),
            "records": [e.record_id for e in evs[:SAMPLE_RECORDS]], "first": first.timestamp,
            "last": evs[-1].timestamp, "computer": first.computer, "rule_file": rule.source,
            "cite": cite_evtx(path, first.record_id, first.event_id)}))
    findings.sort(key=lambda f: (-severity_rank(f.severity), f.title))
    omitted = max(0, len(findings) - MAX_FINDINGS)
    findings = findings[:MAX_FINDINGS]
    if omitted:
        findings.append(Finding(MODULE, "info", f"{omitted} rilevamenti Sigma meno gravi omessi",
                                f"Limite di {MAX_FINDINGS} rilevamenti per file."))
    if stats.bad_records or stats.bad_chunks:
        findings.append(Finding(MODULE, "low", "File EVTX con parti illeggibili",
                                f"{stats.bad_records} record e {stats.bad_chunks} chunk non decodificati."))
    data = {"file": str(path), "records": stats.records, "rules_matched": len(hits), "rules_loaded": len(rules.rules),
            "processes": processes}
    return data, findings
