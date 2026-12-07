"""Gestione di un caso: cartelle, metadati e catena di custodia.

Ogni caso e' una cartella con questa struttura:

    <caso>/
        case.json          metadati (nome, analista, host, data di apertura)
        custody.jsonl      registro append-only di ogni azione, con SHA-256
        artifacts/         output JSON dei moduli
        external/          output grezzi dei tool esterni (Chainsaw, Volatility, ...)
        reports/           report HTML/JSON generati
"""

from __future__ import annotations

import getpass
import hashlib
import json
import platform
import socket
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .findings import Finding

CHUNK = 1024 * 1024


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def _default_analyst() -> str:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover - ambienti senza utente
        return "sconosciuto"


class Case:
    def __init__(self, root: Path, name: Optional[str] = None, analyst: Optional[str] = None):
        self.root = Path(root).resolve()
        self.artifacts = self.root / "artifacts"
        self.external = self.root / "external"
        self.reports = self.root / "reports"
        self.custody_log = self.root / "custody.jsonl"
        self.meta_path = self.root / "case.json"

        for d in (self.root, self.artifacts, self.external, self.reports):
            d.mkdir(parents=True, exist_ok=True)

        if self.meta_path.exists():
            self.meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
        else:
            self.meta = {
                "case_id": str(uuid.uuid4()),
                "name": name or self.root.name,
                "analyst": analyst or _default_analyst(),
                "opened_utc": utc_now(),
                "collector_host": socket.gethostname(),
                "collector_os": f"{platform.system()} {platform.release()}",
            }
            self.meta_path.write_text(json.dumps(self.meta, indent=2), encoding="utf-8")
            self.record("case_opened", case_id=self.meta["case_id"])

        if analyst:
            self.analyst = analyst
        else:
            self.analyst = self.meta.get("analyst") or _default_analyst()

    # -- catena di custodia -------------------------------------------------
    def record(self, action: str, **details: Any) -> None:
        entry = {"ts_utc": utc_now(), "analyst": getattr(self, "analyst", None) or self.meta.get("analyst"),
                 "action": action, **details}
        with open(self.custody_log, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, default=str) + "\n")

    def register_file(self, path: Path, action: str = "file_registered", **details: Any) -> str:
        """Calcola lo SHA-256 di un file prodotto o acquisito e lo registra."""
        digest = sha256_file(path)
        self.record(action, path=str(Path(path).resolve()), sha256=digest, **details)
        return digest

    # -- artefatti ----------------------------------------------------------
    def save_artifact(self, module: str, data: Any, findings: Iterable[Finding] = ()) -> Path:
        findings_list: List[Dict[str, Any]] = [f.to_dict() for f in findings]
        payload = {
            "module": module,
            "generated_utc": utc_now(),
            "case_id": self.meta["case_id"],
            "findings": findings_list,
            "data": data,
        }
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = self.artifacts / f"{module}_{stamp}.json"
        n = 1
        while path.exists():
            path = self.artifacts / f"{module}_{stamp}_{n}.json"
            n += 1
        path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        self.register_file(path, action="artifact_saved", module=module, findings=len(findings_list))
        return path

    def external_dir(self, tool: str) -> Path:
        d = self.external / tool
        d.mkdir(parents=True, exist_ok=True)
        return d

    def load_artifacts(self) -> List[Dict[str, Any]]:
        out = []
        for p in sorted(self.artifacts.glob("*.json")):
            try:
                out.append(json.loads(p.read_text(encoding="utf-8")))
            except json.JSONDecodeError:
                continue
        return out

    def verify_custody(self) -> List[Dict[str, Any]]:
        """Ricontrolla gli hash registrati: restituisce i file alterati o mancanti."""
        problems = []
        latest: Dict[str, str] = {}
        if not self.custody_log.exists():
            return problems
        for line in self.custody_log.read_text(encoding="utf-8").splitlines():
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                problems.append({"path": str(self.custody_log), "problem": "riga di custodia non valida"})
                continue
            if entry.get("sha256") and entry.get("path"):
                latest[entry["path"]] = entry["sha256"]
        for path, digest in latest.items():
            p = Path(path)
            if not p.exists():
                problems.append({"path": path, "problem": "mancante"})
            elif sha256_file(p) != digest:
                problems.append({"path": path, "problem": "hash diverso", "expected": digest})
        return problems
