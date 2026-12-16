from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CLIENT_ROOT = REPO_ROOT / "client-agent"
DATASET_DIR = REPO_ROOT / "sandbox-eval" / "dataset"
MANIFEST = DATASET_DIR / "manifest.json"

if str(CLIENT_ROOT) not in sys.path:
    sys.path.insert(0, str(CLIENT_ROOT))


@pytest.fixture(scope="session")
def rules_pkg():
    from phishguard.rules_engine import load_rules

    return load_rules(REPO_ROOT / "shared" / "rules.json")


@pytest.fixture(scope="session")
def manifest():
    assert MANIFEST.exists(), "请先运行 python3 sandbox-eval/generate_dataset.py 生成评测集"
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def sample_bytes():
    def _get(sample_id: str) -> bytes:
        m = json.loads(MANIFEST.read_text(encoding="utf-8"))
        for s in m["samples"]:
            if s["id"] == sample_id:
                return (DATASET_DIR / s["file"]).read_bytes()
        raise KeyError(sample_id)

    return _get
