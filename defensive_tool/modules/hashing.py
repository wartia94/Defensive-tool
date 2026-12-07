"""Hashing di file e cartelle, con manifest verificabile per la catena di custodia."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional

CHUNK = 1024 * 1024
DEFAULT_ALGOS = ("md5", "sha1", "sha256")


def hash_file(path: Path, algos: Iterable[str] = DEFAULT_ALGOS) -> Dict[str, str]:
    hashers = {a: hashlib.new(a) for a in algos}
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            for h in hashers.values():
                h.update(block)
    return {a: h.hexdigest() for a, h in hashers.items()}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def hash_tree(root: Path, algos: Iterable[str] = DEFAULT_ALGOS, max_size: Optional[int] = None) -> List[dict]:
    """Hash di un file o di tutti i file sotto una cartella (senza seguire i link)."""
    root = Path(root)
    algos = tuple(algos)
    files = [root] if root.is_file() else sorted(
        Path(dp) / name for dp, _, names in os.walk(root, followlinks=False) for name in names
    )
    entries = []
    for p in files:
        entry: dict = {"path": str(p)}
        try:
            st = p.lstat()
            if p.is_symlink():
                entry.update(type="symlink", target=os.readlink(p))
            elif max_size is not None and st.st_size > max_size:
                entry.update(size=st.st_size, skipped=f"oltre {max_size} byte")
            else:
                entry.update(size=st.st_size, mtime_utc=_iso(st.st_mtime), **hash_file(p, algos))
        except (OSError, PermissionError) as exc:
            entry["error"] = str(exc)
        entries.append(entry)
    return entries


def write_manifest(entries: List[dict], out: Path) -> Path:
    out = Path(out)
    out.write_text(json.dumps({"created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                               "files": entries}, indent=2), encoding="utf-8")
    return out


def verify_manifest(manifest_path: Path) -> List[dict]:
    """Ricalcola gli hash di un manifest. Restituisce solo le differenze."""
    data = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    problems = []
    for entry in data.get("files", []):
        algo = next((a for a in ("sha256", "sha1", "md5") if a in entry), None)
        if not algo:
            continue
        p = Path(entry["path"])
        if not p.exists():
            problems.append({"path": entry["path"], "problem": "mancante"})
            continue
        try:
            current = hash_file(p, (algo,))[algo]
        except OSError as exc:
            problems.append({"path": entry["path"], "problem": f"illeggibile: {exc}"})
            continue
        if current != entry[algo]:
            problems.append({"path": entry["path"], "problem": "hash diverso", "algo": algo,
                             "expected": entry[algo], "actual": current})
    return problems
