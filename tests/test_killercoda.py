"""The Killercoda scenarios: generated files match build.py, and each index.json is complete."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "killercoda"


def _build() -> dict[str, str]:
    spec = importlib.util.spec_from_file_location("kc_build", ROOT / "build.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.build()


def test_committed_files_match_build():
    for rel, content in _build().items():
        assert (ROOT / rel).read_text() == content, f"{rel} is stale: run python3 killercoda/build.py"


def test_three_scenarios_reference_existing_files():
    for name in ("bad-deploy", "slow-200s", "traffic-blackhole"):
        doc = json.loads((ROOT / name / "index.json").read_text())
        d = doc["details"]
        files = [d["intro"]["text"], d["intro"]["background"], d["intro"]["foreground"], d["finish"]["text"]]
        for step in d["steps"]:
            files.append(step["text"])
            files += [step["verify"]] if "verify" in step else []
        assert any("verify" in s for s in d["steps"])
        assert doc["backend"]["imageid"] == "kubernetes-kubeadm-1node"
        for f in files:
            assert (ROOT / name / f).is_file(), f"{name}/{f}"
