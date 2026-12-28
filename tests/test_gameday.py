"""Stage 6: every GameDay scenario must rank the right culprit #1 through Stages 1-3."""

from __future__ import annotations

import pytest

from sre_kit.models import FailureClass
from sre_kit.stages.s6_verify import run_gameday, run_scenario, scenarios


@pytest.mark.parametrize("scenario", scenarios(), ids=lambda s: s.key)
def test_scenario_passes(scenario) -> None:
    result = run_scenario(scenario)
    assert result.passed, result.errors
    assert result.ranked_first == scenario.expected_culprit


def test_required_scenarios_present() -> None:
    keys = {s.key for s in scenarios()}
    assert {"auth-401-secret-rotation", "edge-502-ingress-timeout", "saturation-memory-flatline"} <= keys


def test_scenarios_have_closer_decoys() -> None:
    """The culprit is never simply the most recent change, so proximity alone cannot pass."""
    for sc in scenarios():
        nearest = max(sc.changes, key=lambda c: c.timestamp)
        assert nearest.id != sc.expected_culprit, sc.key


def test_gameday_detects_a_broken_correlator() -> None:
    sc = scenarios()[0]
    sc.expected_class = FailureClass.EDGE  # wrong expectation -> must fail, proving the check bites
    assert not run_scenario(sc).passed


def test_selection_and_unknown() -> None:
    assert len(run_gameday(["canary-regression"])) == 1
    with pytest.raises(ValueError):
        run_gameday(["nope"])
