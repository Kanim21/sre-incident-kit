"""Stage 4: postmortem rendering from saved evidence."""

from __future__ import annotations

import subprocess
from pathlib import Path

from sre_kit.demo import demo_alert, demo_metrics, demo_store
from sre_kit.models import EvidenceBundle
from sre_kit.stages.s1_detect import parse_webhook
from sre_kit.stages.s2_triage import triage
from sre_kit.stages.s3_mitigate import plan_rollback, run_mitigation
from sre_kit.stages.s4_learn import write_postmortem


def test_postmortem_from_saved_bundle(tmp_path: Path) -> None:
    bundle = triage(parse_webhook(demo_alert())[0], demo_metrics(), demo_store(tmp_path))
    run_mitigation(bundle, plan_rollback(bundle), execute=True, confirm=lambda c: True,
                   runner=lambda a: subprocess.CompletedProcess(a, 0, "ok", ""), save_to=tmp_path)
    saved = EvidenceBundle.load(tmp_path / f"{bundle.incident.id}.json")
    path = write_postmortem(saved, tmp_path / "pm")
    assert path.name == "incident-20261117-checkout.md"
    md = path.read_text()
    for heading in ("## Timeline", "## Impact & Burn Rate", "## Root Cause Evidence",
                    "## What Worked / What Didn't", "## Action Items / ADR"):
        assert heading in md
    assert "chg-checkout-payment-secret" in md
    assert "argocd app rollback checkout-secrets 40" in md
    assert "docs/adr/0001-secret-rotation" in md
    assert "14.4x" in md
    assert saved.mitigations[0].operator not in md.replace("_team_", "")  # blameless: no operator names


def test_postmortem_without_mitigation(tmp_path: Path) -> None:
    bundle = triage(parse_webhook(demo_alert())[0], demo_metrics(), demo_store(tmp_path))
    md = write_postmortem(bundle, tmp_path).read_text()
    assert "No executed mitigation is recorded" in md
