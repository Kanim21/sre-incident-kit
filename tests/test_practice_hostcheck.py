"""Host check: parsing, thresholds, redaction, the print-script, and VM faults (fake SSH only)."""
from __future__ import annotations

import json
import shlex

import pytest

from sre_kit.lab import Result
from sre_kit.practice import hostcheck as hc
from sre_kit.store import IncidentStore

LINUX_DF = ["Filesystem 1024-blocks Used Available Capacity Mounted on",
            "/dev/sda1 10000 9500 500 95% /",
            "/dev/sdb1 10000 1000 9000 10% /data",
            "devfs 200 200 0 100% /dev",
            "map auto_home 0 0 0 100% /System/Volumes/Data/home"]


def doc(**over):
    d = {"kind": hc.KIND, "version": 1, "host": ["web-1"], "time": ["2026-12-30T10:00:00Z"],
         "kernel": ["Linux 6.1"], "cpus": ["2"], "load": ["0.10 0.20 0.30 1/100 42"],
         "memory": ["MemTotal: 1000000 kB", "MemAvailable: 500000 kB", "SwapTotal: 0 kB", "SwapFree: 0 kB"],
         "disk": ["Filesystem 1024-blocks Used Available Capacity Mounted on", "/dev/sda1 10000 1000 9000 10% /"],
         "inodes": ["Filesystem Inodes IUsed IFree IUse% Mounted on", "/dev/sda1 1000 10 990 1% /"],
         "processes": ["1 root 0.0 0.1 1000 systemd"], "failed_services": [], "listening": ["tcp LISTEN 0 128 *:22"],
         "errors": [], "oom": []}
    d.update(over)
    return json.dumps(d)


def test_healthy_report_has_no_findings_and_never_claims_health():
    r = hc.parse(doc())
    assert hc.analyze(r) == [] and hc.unknowns(r) == []
    text = hc.render_text(r)
    assert "not proof that the host is healthy" in text


def test_df_skips_header_pseudo_and_zero_size_mounts():
    disks = hc._df(LINUX_DF)
    assert [(d.mount, d.used_pct) for d in disks] == [("/", 95.0), ("/data", 10.0)]


def test_df_mount_with_spaces():
    assert hc._df(["/dev/x 100 99 1 99% /Volumes/My Disk"])[0].mount == "/Volumes/My Disk"


def test_every_threshold_produces_a_finding_with_a_read_only_next_command():
    r = hc.parse(doc(disk=LINUX_DF, inodes=["/dev/sda1 1000 950 50 95% /var"],
                     memory=["MemTotal: 1000000 kB", "MemAvailable: 50000 kB"], load=["9.0 5.0 1.0 1/1 1"],
                     processes=["77 bob 99.0 1.0 5000 spin"], failed_services=["nginx.service loaded failed failed x"],
                     errors=["kernel: error"], oom=["Out of memory: Killed process 77"]))
    whats = [f.what for f in hc.analyze(r)]
    assert whats == ["Disk space", "Inodes", "Memory", "OOM kills", "Load", "Busy process", "Failed service",
                     "Recent errors"]
    for f in hc.analyze(r):
        assert not any(w in f.next_command for w in ("rm ", "kill ", "restart", "systemctl stop"))


def test_missing_sections_are_unknown_not_healthy():
    r = hc.parse(json.dumps({"kind": hc.KIND}))
    assert hc.analyze(r) == []
    unk = hc.unknowns(r)
    assert any("memory" in u for u in unk) and any("disk" in u for u in unk) and any("load" in u for u in unk)
    assert "Unknown (could not be read)" in hc.render_text(r)


def test_hostile_unit_names_never_reach_a_command():
    r = hc.parse(doc(failed_services=["$(rm -rf /).service x", "ok.service loaded failed"]))
    cmds = [f.next_command for f in hc.analyze(r)]
    assert len(cmds) == 1 and "ok.service" in cmds[0] and "rm -rf" not in " ".join(cmds)


def test_mount_is_shell_quoted():
    r = hc.parse(doc(disk=["/dev/x 100 99 1 99% /a b;reboot"]))
    f = hc.analyze(r)[0]
    assert shlex.quote("/a b;reboot") in f.next_command


def test_secrets_are_redacted_on_import():
    r = hc.parse(doc(errors=["login failed password=hunter2hunter2 for x"]))
    assert "hunter2" not in " ".join(r.errors)


@pytest.mark.parametrize("text", ["", "not json", json.dumps({"kind": "other"}), "{bad"])
def test_rejects_things_that_are_not_a_host_check(text):
    with pytest.raises(hc.HostCheckError):
        hc.parse(text)


def test_rejects_oversized_input():
    with pytest.raises(hc.HostCheckError):
        hc.parse("x" * (hc.MAX_INPUT_BYTES + 1))


def test_leading_terminal_noise_is_ignored():
    assert hc.parse("$ sh check.sh\n" + doc()).host == "web-1"


def test_script_is_read_only_and_has_no_dependencies():
    s = hc.SCRIPT
    for bad in ("rm ", "kill ", "pkill", "curl", "wget", "python", "> /", "systemctl restart", "apt", "yum"):
        assert bad not in s, bad
    assert s.startswith("#!/bin/sh") and "REDACTED" in s


@pytest.mark.parametrize("host", ["", "-oProxyCommand=x", "a b"])
def test_ssh_refuses_option_like_hosts(host):
    with pytest.raises(hc.HostCheckError):
        hc.ssh_argv(host)


def test_ssh_uses_batch_mode_and_sends_the_script_on_stdin():
    seen = []

    def runner(argv, stdin):
        seen.append((list(argv), stdin))
        return Result(0, doc())

    assert hc.run_over_ssh("vm1", runner).host == "web-1"
    argv, stdin = seen[0]
    assert argv[:5] == ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15"] and "--" in argv
    assert stdin == hc.SCRIPT


class FakeVm:
    """A fake host: the fault shows only between inject and undo."""

    def __init__(self, fault: hc.VmFault, shows: bool = True, undo_works: bool = True):
        self.fault, self.shows, self.undo_works, self.on, self.calls = fault, shows, undo_works, False, []

    def __call__(self, argv, stdin):
        self.calls.append(list(argv))
        if stdin == hc.SCRIPT:
            extra = {}
            if self.on and self.shows:
                k = self.fault.finding
                if k == "Disk space":
                    extra["disk"] = [f"/dev/loop0 100 100 0 100% {self.fault.marker}"]
                elif k == "Inodes":
                    extra["inodes"] = [f"/dev/loop0 100 100 0 100% {self.fault.marker}"]
                elif k == "Failed service":
                    extra["failed_services"] = [f"{self.fault.marker}.service loaded failed failed"]
                elif k == "Busy process":
                    extra["processes"] = [f"9 root 100.0 0.1 100 {self.fault.marker}"]
            return Result(0, doc(**extra))
        script = argv[-1]
        if self.fault.inject in shlex.split(script)[0]:
            self.on = True
        elif self.undo_works:
            self.on = False
        return Result(0)


@pytest.mark.parametrize("fault", hc.VM_FAULTS, ids=lambda f: f.key)
def test_each_vm_fault_is_detected_undone_and_recorded(tmp_path, fault):
    store = IncidentStore(tmp_path / "db")
    vm = FakeVm(fault)
    run = hc.VmPractice("vm1", store, runner=vm, say=lambda _: None).run(fault.key)
    assert run.passed and run.detected and run.recovered
    sudo = [c for c in vm.calls if "sudo" in c]
    assert len(sudo) == 2 and all(c[c.index("sudo") + 1] == "-n" for c in sudo)
    saved = store.practice_runs(10)[0]
    assert saved["target"] == "linux-vm" and saved["fault"] == fault.key and saved["passed"]


def test_a_miss_is_saved_like_a_pass(tmp_path):
    store = IncidentStore(tmp_path / "db")
    run = hc.VmPractice("vm1", store, runner=FakeVm(hc.VM_FAULTS[0], shows=False), say=lambda _: None).run("full-disk")
    assert not run.passed and not run.detected
    assert store.practice_runs(10)[0]["passed"] in (0, False)


def test_undo_runs_even_when_the_check_fails(tmp_path):
    vm = FakeVm(hc.VM_FAULTS[2])
    calls = {"n": 0}

    def runner(argv, stdin):
        if stdin == hc.SCRIPT:
            calls["n"] += 1
            if calls["n"] == 2:
                return Result(255, "", "connection lost")
        return vm(argv, stdin)

    with pytest.raises(hc.HostCheckError):
        hc.VmPractice("vm1", IncidentStore(tmp_path / "db"), runner=runner, say=lambda _: None).run("failed-service")
    assert vm.on is False  # undo ran


def test_blind_mode_hides_the_fault_until_after_the_check(tmp_path):
    out = []
    vm = FakeVm(hc.VM_FAULTS[4])

    class Pick:
        def choice(self, seq):
            return hc.VM_FAULTS[4]

    hc.VmPractice("vm1", IncidentStore(tmp_path / "db"), runner=vm, say=out.append, rng=Pick()).run(None, blind=True)
    said = next(i for i, x in enumerate(out) if x.startswith("Host check said"))
    reveal = next(i for i, x in enumerate(out) if x.startswith("The fault was"))
    assert said < reveal
    assert not any(hc.VM_FAULTS[4].inject in x for x in out)


def test_blind_with_a_named_fault_is_refused(tmp_path):
    with pytest.raises(hc.HostCheckError):
        hc.VmPractice("vm1", IncidentStore(tmp_path / "db"), runner=FakeVm(hc.VM_FAULTS[0])).run("full-disk", blind=True)


def test_refuses_when_the_host_already_shows_the_fault(tmp_path):
    vm = FakeVm(hc.VM_FAULTS[0])
    vm.on = True
    with pytest.raises(hc.HostCheckError, match="already shows"):
        hc.VmPractice("vm1", IncidentStore(tmp_path / "db"), runner=vm, say=lambda _: None).run("full-disk")
    assert not any("sudo" in c for c in vm.calls)
