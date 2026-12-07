"""Esecuzione sicura dei tool esterni (niente shell, timeout, output catturato)."""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Sequence


@dataclass
class ToolResult:
    cmd: List[str]
    returncode: Optional[int]
    stdout: str
    stderr: str
    duration_s: float
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.returncode == 0

    def to_dict(self, max_output: int = 20000) -> dict:
        d = asdict(self)
        d["stdout"] = d["stdout"][-max_output:]
        d["stderr"] = d["stderr"][-max_output:]
        return d


def find_binary(candidates: Iterable[str]) -> Optional[str]:
    for name in candidates:
        path = shutil.which(name)
        if path:
            return path
    return None


def run(cmd: Sequence[str], timeout: int = 3600, cwd: Optional[Path] = None) -> ToolResult:
    cmd = [str(c) for c in cmd]
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return ToolResult(cmd, proc.returncode, proc.stdout, proc.stderr, time.monotonic() - start)
    except FileNotFoundError as exc:
        return ToolResult(cmd, None, "", "", time.monotonic() - start, f"eseguibile non trovato: {exc}")
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return ToolResult(cmd, None, out, err, time.monotonic() - start, f"timeout dopo {timeout}s")
