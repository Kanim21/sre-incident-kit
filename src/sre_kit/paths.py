"""Filesystem locations for fixtures and local state."""

from __future__ import annotations

import os
from pathlib import Path


def fixtures_dir() -> Path:
    """Return the fixtures directory (packaged copy first, then the repo checkout)."""
    packaged = Path(__file__).parent / "fixtures"
    if packaged.is_dir():
        return packaged
    return Path(__file__).resolve().parents[2] / "fixtures"


def state_dir(override: str | Path | None = None) -> Path:
    """Return (and create) the state directory: ``--state-dir`` > ``$SRE_KIT_HOME`` > ``./.sre-kit``."""
    path = Path(override or os.environ.get("SRE_KIT_HOME", ".sre-kit"))
    path.mkdir(parents=True, exist_ok=True)
    return path


def incidents_dir(state: Path) -> Path:
    """Return (and create) the directory holding saved incident evidence bundles."""
    path = state / "incidents"
    path.mkdir(parents=True, exist_ok=True)
    return path


def pack_dir() -> Path:
    """Return the detection pack (packaged copy first, then ``deploy/detection-pack``)."""
    packaged = Path(__file__).parent / "detection_pack"
    if packaged.is_dir():
        return packaged
    return Path(__file__).resolve().parents[2] / "deploy" / "detection-pack"
