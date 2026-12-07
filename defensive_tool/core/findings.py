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


def severity_rank(severity: str) -> int:
    try:
        return SEVERITIES.index(severity)
    except ValueError:
        return -1
