"""Publish local JSON state without exposing partial or concurrent writes."""
from __future__ import annotations

import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
import time


def write_json(path: Path, payload: dict, *, attempts: int = 1) -> None:
    """Preserve each caller's Windows sharing retry budget."""
    if attempts < 1:
        raise ValueError("expected at least one replace attempt")
    path.parent.mkdir(parents=True, exist_ok=True)
    # Distinct sibling files let two writers publish independently on one volume.
    stream = NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                prefix=path.name + ".", suffix=".tmp", delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        for attempt in range(attempts):
            try:
                os.replace(temporary, path)
                return
            except PermissionError:
                if attempt + 1 == attempts:
                    raise
                time.sleep(0.05)
    finally:
        temporary.unlink(missing_ok=True)
