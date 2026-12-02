from __future__ import annotations

import json
import os
from pathlib import Path

from bastion_core.models import AppManifest


def resolve_catalog_dir(catalog_dir: Path | None = None) -> Path:
    if catalog_dir is not None:
        return catalog_dir
    env_dir = os.environ.get("BASTION_CATALOG_DIR")
    if env_dir:
        return Path(env_dir)
    return Path(__file__).resolve().parents[4] / "catalog"


def load_catalog(catalog_dir: Path | None = None) -> dict[str, AppManifest]:
    directory = resolve_catalog_dir(catalog_dir)
    if not directory.is_dir():
        raise FileNotFoundError(f"Catalog directory not found: {directory}")

    manifests: dict[str, AppManifest] = {}
    for path in sorted(directory.glob("*.json")):
        raw = json.loads(path.read_text(encoding="utf-8"))
        manifest = AppManifest.model_validate(raw)
        if not manifest.certified:
            raise ValueError(f"Refusing to load uncertified manifest: {manifest.id}")
        if manifest.compose_guard_score < 90:
            raise ValueError(f"Manifest {manifest.id} below security score threshold")
        manifests[manifest.id] = manifest

    if not manifests:
        raise ValueError(f"No certified manifests found in {directory}")
    return manifests
