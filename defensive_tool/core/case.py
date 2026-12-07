"""Gestione di un caso: cartelle, metadati e catena di custodia.

Ogni caso e' una cartella con questa struttura:

    <caso>/
        case.json          metadati (nome, analista, host, data di apertura)
        custody.jsonl      registro append-only di ogni azione, con SHA-256
        AGENTS.md          entry file generato: stato del caso e dove cercare
        artifacts/         output JSON dei moduli (+ _index.md generato)
        external/          output grezzi dei tool esterni (+ _index.md generato)
        playbook/          copia del playbook eseguito e verdetto di ogni fase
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
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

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
        self.playbook_dir = self.root / "playbook"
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

    @classmethod
    def open_existing(cls, root: Path, analyst: Optional[str] = None) -> "Case":
        """Apre un caso gia' esistente; un percorso sbagliato non ne crea uno nuovo."""
        root = Path(root)
        if not (root / "case.json").is_file():
            raise FileNotFoundError(f"{root} non e' una cartella di caso (manca case.json)")
        return cls(root, analyst=analyst)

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

    def custody_entries(self) -> Tuple[List[Dict[str, Any]], int]:
        """Voci valide del registro e numero di righe illeggibili."""
        entries: List[Dict[str, Any]] = []
        bad = 0
        if self.custody_log.exists():
            for line in self.custody_log.read_text(encoding="utf-8").splitlines():
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    bad += 1
        return entries, bad

    def custody_hashes(self) -> Dict[str, str]:
        """Ultimo SHA-256 registrato per ogni percorso."""
        entries, _ = self.custody_entries()
        return {e["path"]: e["sha256"] for e in entries if e.get("sha256") and e.get("path")}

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
        self.refresh_index()
        return path

    def iter_artifacts(self) -> Iterator[Tuple[Path, Dict[str, Any]]]:
        """Artefatti del caso in ordine di nome. Del modulo "correlate" vale solo l'ultimo:
        ogni esecuzione del grafo sostituisce le correlazioni della precedente."""
        paths = sorted(self.artifacts.glob("*.json"))
        correlated = [p for p in paths if p.name.startswith("correlate_")]
        stale = set(correlated[:-1])
        for p in paths:
            if p in stale:
                continue
            try:
                yield p, json.loads(p.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue

    def load_artifacts(self) -> List[Dict[str, Any]]:
        return [payload for _, payload in self.iter_artifacts()]

    def external_dir(self, tool: str) -> Path:
        d = self.external / tool
        d.mkdir(parents=True, exist_ok=True)
        return d

    # -- file generati --------------------------------------------------------
    def refresh_index(self) -> None:
        """Riscrive AGENTS.md e gli _index.md. Sono derivati dal disco, non sono prove:
        non entrano nella catena di custodia e un errore qui non deve fermare l'analisi."""
        from .index import write_generated_files

        try:
            write_generated_files(self)
        except Exception as exc:  # pragma: no cover - difesa: l'indice non blocca mai le prove
            self.record("index_refresh_failed", error=f"{type(exc).__name__}: {exc}")

    # -- verifica -------------------------------------------------------------
    def verify_custody(self) -> List[Dict[str, Any]]:
        """Ricontrolla gli hash registrati: restituisce i file alterati o mancanti."""
        problems: List[Dict[str, Any]] = []
        _, bad = self.custody_entries()
        if bad:
            problems.append({"path": str(self.custody_log), "problem": f"{bad} righe di custodia non valide"})
        for path, digest in self.custody_hashes().items():
            p = Path(path)
            if not p.exists():
                problems.append({"path": path, "problem": "mancante"})
            elif sha256_file(p) != digest:
                problems.append({"path": path, "problem": "hash diverso", "expected": digest})
        return problems
