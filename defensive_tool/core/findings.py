"""Modello comune per i rilevamenti (findings) prodotti dai moduli."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict

SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class Finding:
    module: str
    severity: str
    title: str
    detail: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"severita' non valida: {self.severity}")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def cite(file, text: str, ignore_case: bool = False, limit: int = 500) -> Dict[str, Any]:
    """Citazione verificabile di una prova: la riga del file sorgente che motiva il rilevamento.

    Va messa in `evidence["cite"]`. `dtool verify --case` controlla che il testo compaia
    davvero nel file (spazi normalizzati; gli IOC "defanged" vengono riportati alla forma normale).
    """
    from pathlib import Path

    out: Dict[str, Any] = {"file": str(Path(file).resolve()), "text": " ".join(str(text).split())[:limit]}
    if ignore_case:
        out["ignore_case"] = True
    return out


def severity_rank(severity: str) -> int:
    try:
        return SEVERITIES.index(severity)
    except ValueError:
        return -1
