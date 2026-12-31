"""sre-kit export / import: one file between machines, never overwriting, never mixing demo and real."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sre_kit import transfer
from sre_kit.cli import app
from sre_kit.config import Config
from sre_kit.demo import demo_alert
from sre_kit.stages.s1_detect import ingest_webhook
from sre_kit.store import IncidentStore


def seeded(path: Path) -> tuple[IncidentStore, str]:
    s = IncidentStore(path)
    iid = ingest_webhook(demo_alert(), s, config=Config()).created[0].id
    s.save_postmortem(iid, "# What happened\n<script>x</script>", title="pm", incident_id=iid, author="me")
    s.save_practice_run(target="killercoda", version="v", fault="errors", blind=True, with_change=None,
                        detected_after_s=30.0, triage_said="No likely change found", true_cause="c",
                        recovered=True, passed=False, data={"group": "errors"})
    return s, iid


def test_round_trip_brings_incident_postmortem_and_results(tmp_path):
    src, iid = seeded(tmp_path / "a.db")
    text = transfer.dumps(transfer.export(src))
    dst = IncidentStore(tmp_path / "b.db")
    rep = transfer.import_(dst, text)
    assert rep.incidents == [iid] and rep.postmortems == [iid] and rep.results["practice_runs"] == 1
    assert dst.query("SELECT COUNT(*) AS n FROM alerts WHERE incident_id = ?", (iid,))[0]["n"] >= 1
    pm = dst.query("SELECT markdown FROM postmortems WHERE doc_key = ?", (iid,))[0]["markdown"]
    assert "<script>" in pm  # stored as text, exactly; escaping happens where it is shown
    run = dst.practice_runs(5)[0]
    assert run["target"] == "killercoda" and not run["passed"]


def test_the_same_file_is_refused_the_second_time(tmp_path):
    src, _ = seeded(tmp_path / "a.db")
    text = transfer.dumps(transfer.export(src))
    dst = IncidentStore(tmp_path / "b.db")
    transfer.import_(dst, text)
    with pytest.raises(transfer.TransferError, match="imported already"):
        transfer.import_(dst, text)


def test_existing_incidents_are_skipped_never_overwritten_and_results_not_doubled(tmp_path):
    src, iid = seeded(tmp_path / "a.db")
    first = transfer.dumps(transfer.export(src))
    dst = IncidentStore(tmp_path / "b.db")
    transfer.import_(dst, first)
    src.save_practice_run(target="lab", version="v", fault="latency", blind=False, with_change=None,
                          detected_after_s=None, triage_said="x", true_cause="c", recovered=False, passed=False,
                          data={})
    rep = transfer.import_(dst, transfer.dumps(transfer.export(src)))
    assert rep.incidents == [] and iid in rep.skipped and rep.results["practice_runs"] == 1
    assert len(dst.practice_runs(10)) == 2


def test_demo_exports_never_enter_a_real_database(tmp_path):
    src, _ = seeded(tmp_path / "a.db")
    text = transfer.dumps(transfer.export(src, demo=True))
    with pytest.raises(transfer.TransferError, match="demo"):
        transfer.import_(IncidentStore(tmp_path / "b.db"), text)
    assert transfer.import_(IncidentStore(tmp_path / "c.db"), text, demo_store=True).incidents


@pytest.mark.parametrize("text, match", [
    ("nope", "not JSON"), ("[]", "not an sre-kit export"), (json.dumps({"kind": "sre-kit-export", "version": 9}), "version"),
    (json.dumps({"kind": "sre-kit-export", "version": 1, "incidents": {}, "postmortems": {}, "results": {}}), "incidents")])
def test_malformed_files_are_refused(tmp_path, text, match):
    with pytest.raises(transfer.TransferError, match=match):
        transfer.import_(IncidentStore(tmp_path / "b.db"), text)


def test_unknown_columns_are_ignored_and_bad_rows_roll_back_everything(tmp_path):
    src, iid = seeded(tmp_path / "a.db")
    doc = transfer.export(src)
    doc["incidents"][0]["evil; DROP TABLE incidents"] = "x"
    doc["incidents"].append({"no": "id"})
    dst = IncidentStore(tmp_path / "b.db")
    with pytest.raises(transfer.TransferError):
        transfer.import_(dst, transfer.dumps(doc))
    assert dst.query("SELECT COUNT(*) AS n FROM incidents")[0]["n"] == 0
    doc["incidents"].pop()
    assert transfer.import_(dst, transfer.dumps(doc)).incidents == [iid]


def test_cli_export_and_import(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    seeded(a / "incidents.db")
    out = tmp_path / "x.json"
    r = CliRunner().invoke(app, ["export", "--out", str(out), "--state-dir", str(a)])
    assert r.exit_code == 0, r.output
    r = CliRunner().invoke(app, ["import", str(out), "--state-dir", str(b)])
    assert r.exit_code == 0 and "1 incidents imported" in r.output, r.output
    r = CliRunner().invoke(app, ["import", str(out), "--state-dir", str(b)])
    assert r.exit_code != 0
