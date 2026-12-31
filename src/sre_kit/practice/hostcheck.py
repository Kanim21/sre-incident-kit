"""``sre-kit host-check``: a read-only look at one Linux machine, for SadServers and a VM.

* :data:`SCRIPT` is one short POSIX ``sh`` script with no dependencies. It only reads:
  load, memory, disk space and inodes, the busiest processes (names only, never their
  arguments), failed services, listening ports, recent errors and OOM kills. Lines that
  look like secrets are masked before anything is printed. It prints compact JSON.
* :func:`parse` reads that JSON back (and masks it again with the kit's own redaction).
* :func:`analyze` says what looks abnormal and which read-only command to run next.
  It never claims to know the cause and never suggests a complete fix.
* :class:`VmPractice` runs five safe practice faults on a VM over SSH, each with an undo
  step and a time limit, and scores whether the host check noticed.

Thresholds are fixed here and the same for every machine.
"""

from __future__ import annotations

import json
import random
import shlex
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from sre_kit.lab import Result, Runner, subprocess_runner
from sre_kit.redact import redact

KIND = "sre-kit-host-check"
MAX_INPUT_BYTES = 512 * 1024

#: The script printed by ``--print-script``. Read-only; POSIX sh, awk and sed only.
SCRIPT = r"""#!/bin/sh
# sre-kit host-check v1: read-only. Prints one line of JSON. Masks likely secrets.
LC_ALL=C; export LC_ALL
mask() { sed -E 's/(([Pp]ass(word|wd)?|[Ss]ecret|[Tt]oken|[Aa]pi[_-]?[Kk]ey|[Aa]uth[A-Za-z]*)[=: ]+)[^ ,;]+/\1[REDACTED]/g; s/([Bb]earer|[Bb]asic) [A-Za-z0-9._~+\/=-]{8,}/\1 [REDACTED]/g; s/[A-Za-z0-9+\/=_-]{32,}/[REDACTED]/g; s#://[^/ :@]+:[^/ @]+@#://[REDACTED]@#g'; }
arr() { mask | awk 'BEGIN{printf "["} {gsub(/\\/,"\\\\"); gsub(/"/,"\\\""); gsub(/\t/," "); gsub(/[\001-\037]/,""); printf "%s\"%s\"", (NR>1?",":""), substr($0,1,300)} END{printf "]"}'; }
str() { printf '%s' "$1" | arr; }
printf '{"kind":"sre-kit-host-check","version":1'
printf ',"host":%s' "$(str "$(hostname 2>/dev/null)")"
printf ',"time":%s' "$(str "$(date -u +%Y-%m-%dT%H:%M:%SZ)")"
printf ',"kernel":%s' "$(str "$(uname -sr 2>/dev/null)")"
printf ',"cpus":%s' "$(str "$(getconf _NPROCESSORS_ONLN 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null)")"
printf ',"load":%s' "$(cat /proc/loadavg 2>/dev/null | arr)"
printf ',"memory":%s' "$(grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null | arr)"
printf ',"disk":%s' "$(df -P -k 2>/dev/null | grep -v -E '^(tmpfs|devtmpfs|overlay|squashfs|udev|none) ' | arr)"
printf ',"inodes":%s' "$(df -P -i 2>/dev/null | grep -v -E '^(tmpfs|devtmpfs|overlay|squashfs|udev|none) ' | arr)"
printf ',"processes":%s' "$( (ps -eo pid=,user=,pcpu=,pmem=,rss=,comm= --sort=-pcpu 2>/dev/null || ps -eo pid=,user=,pcpu=,pmem=,rss=,comm= 2>/dev/null) | head -n 12 | arr)"
printf ',"failed_services":%s' "$(systemctl --failed --no-legend --plain 2>/dev/null | head -n 20 | arr)"
printf ',"listening":%s' "$( (ss -H -ltnu 2>/dev/null || netstat -ltnu 2>/dev/null) | head -n 40 | arr)"
printf ',"errors":%s' "$( (journalctl -p err -n 25 --no-pager -o short 2>/dev/null || tail -n 300 /var/log/syslog /var/log/messages 2>/dev/null | grep -i -E 'error|fail|crit' | tail -n 25) | arr)"
printf ',"oom":%s' "$( (journalctl -k -n 400 --no-pager 2>/dev/null || dmesg 2>/dev/null) | grep -i -E 'out of memory|killed process|oom-kill' | tail -n 10 | arr)"
printf '}\n'
"""


class HostCheckError(ValueError):
    """The pasted text is not a host check, or is too big."""


@dataclass
class Disk:
    filesystem: str
    mount: str
    used_pct: float


@dataclass
class Proc:
    pid: str
    user: str
    cpu: float
    mem: float
    rss_kb: int
    name: str


@dataclass
class HostReport:
    host: str
    time: str
    kernel: str
    cpus: int | None
    load: tuple[float, float, float] | None
    mem_total_kb: int | None
    mem_available_kb: int | None
    swap_total_kb: int | None
    swap_free_kb: int | None
    disks: list[Disk]
    inodes: list[Disk]
    processes: list[Proc]
    failed_services: list[str]
    listening: list[str]
    errors: list[str]
    oom: list[str]


@dataclass
class Finding:
    what: str
    value: str
    why: str
    next_command: str


def _lines(v: Any) -> list[str]:
    if not isinstance(v, list):
        return []
    return [redact(str(x))[:300] for x in v[:60] if str(x).strip()]


def _one(v: Any) -> str:
    lines = _lines(v)
    return lines[0] if lines else ""


_PSEUDO = ("/dev", "/proc", "/sys", "/run", "/snap/", "/System/Volumes/VM")


def _df(lines: list[str]) -> list[Disk]:
    """``df -P`` lines: the last ``N%`` column is the use, and the mount (starting with /) follows."""
    out = []
    for line in lines:
        parts = line.split()
        idx = next((i for i in range(len(parts) - 2, 0, -1)
                    if parts[i].endswith("%") and parts[i][:-1].isdigit() and parts[i + 1].startswith("/")), None)
        if idx is None:
            continue  # the header, or a line df split oddly
        if idx >= 4 and parts[idx - 3] == "0":
            continue  # a zero-size filesystem (autofs, a map) always reads 100%
        mount = " ".join(parts[idx + 1:])
        if mount.startswith(_PSEUDO) and mount != "/":
            continue  # pseudo-filesystems are always "full"
        out.append(Disk(parts[0], mount, float(parts[idx][:-1])))
    return out


def _procs(lines: list[str]) -> list[Proc]:
    out = []
    for line in lines:
        p = line.split(None, 5)
        try:
            out.append(Proc(p[0], p[1], float(p[2]), float(p[3]), int(p[4]), p[5] if len(p) > 5 else ""))
        except (IndexError, ValueError):
            continue
    return out


def parse(text: str) -> HostReport:
    if len(text.encode()) > MAX_INPUT_BYTES:
        raise HostCheckError(f"the host check is larger than {MAX_INPUT_BYTES // 1024} KiB")
    start = text.find("{")
    try:
        doc = json.loads(text[start:]) if start >= 0 else None
    except json.JSONDecodeError as e:
        raise HostCheckError(f"not JSON from sre-kit host-check: {e}") from None
    if not isinstance(doc, dict) or doc.get("kind") != KIND:
        raise HostCheckError("not output from `sre-kit host-check --print-script`")
    mem: dict[str, int] = {}
    for line in _lines(doc.get("memory")):
        k, _, v = line.partition(":")
        num = v.strip().split(" ")[0]
        if num.isdigit():
            mem[k.strip()] = int(num)
    load = None
    lp = _one(doc.get("load")).split()
    try:
        load = (float(lp[0]), float(lp[1]), float(lp[2]))
    except (IndexError, ValueError):
        pass
    cpus = _one(doc.get("cpus"))
    return HostReport(
        host=_one(doc.get("host"))[:100], time=_one(doc.get("time"))[:40], kernel=_one(doc.get("kernel"))[:100],
        cpus=int(cpus) if cpus.isdigit() and int(cpus) > 0 else None, load=load,
        mem_total_kb=mem.get("MemTotal"), mem_available_kb=mem.get("MemAvailable"),
        swap_total_kb=mem.get("SwapTotal"), swap_free_kb=mem.get("SwapFree"),
        disks=_df(_lines(doc.get("disk"))), inodes=_df(_lines(doc.get("inodes"))),
        processes=_procs(_lines(doc.get("processes"))), failed_services=_lines(doc.get("failed_services")),
        listening=_lines(doc.get("listening")), errors=_lines(doc.get("errors")), oom=_lines(doc.get("oom")))


#: fixed thresholds, the same for every machine
DISK_PCT, INODE_PCT, MEM_AVAILABLE_PCT, LOAD_PER_CPU, PROC_CPU_PCT = 90.0, 90.0, 10.0, 2.0, 80.0


def _q(path: str) -> str:
    return shlex.quote(path)


def analyze(r: HostReport) -> list[Finding]:
    """What looks abnormal, and one read-only command to look further. Never a cause or a fix."""
    out: list[Finding] = []
    for d in r.disks:
        if d.used_pct >= DISK_PCT:
            out.append(Finding("Disk space", f"{d.mount} is {d.used_pct:.0f}% full",
                               f"at or above {DISK_PCT:.0f}%",
                               f"sudo du -xh --max-depth=2 {_q(d.mount)} 2>/dev/null | sort -h | tail -n 15"))
    for d in r.inodes:
        if d.used_pct >= INODE_PCT:
            out.append(Finding("Inodes", f"{d.mount} has used {d.used_pct:.0f}% of its inodes",
                               f"at or above {INODE_PCT:.0f}% (files can't be created even with free space)",
                               f"sudo find {_q(d.mount)} -xdev -type f 2>/dev/null | cut -d/ -f1-4 | sort | uniq -c "
                               "| sort -n | tail -n 10"))
    if r.mem_total_kb and r.mem_available_kb is not None:
        pct = 100 * r.mem_available_kb / r.mem_total_kb
        if pct < MEM_AVAILABLE_PCT:
            out.append(Finding("Memory", f"{pct:.0f}% available", f"below {MEM_AVAILABLE_PCT:.0f}%",
                               "ps -eo pid,user,rss,comm --sort=-rss | head -n 10"))
    if r.oom:
        out.append(Finding("OOM kills", f"{len(r.oom)} recent OOM messages", "the kernel killed a process for memory",
                           "journalctl -k --no-pager | grep -i -E 'out of memory|killed process' | tail -n 20"))
    if r.load and r.cpus:
        per = r.load[0] / r.cpus
        if per >= LOAD_PER_CPU:
            out.append(Finding("Load", f"1-minute load {r.load[0]:.2f} on {r.cpus} CPUs",
                               f"{LOAD_PER_CPU:.0f}x the CPU count or more", "top -b -n 1 | head -n 20"))
    for p in r.processes:
        if p.cpu >= PROC_CPU_PCT:
            out.append(Finding("Busy process", f"{p.name or '?'} (pid {p.pid}, {p.user}) at {p.cpu:.0f}% CPU",
                               f"at or above {PROC_CPU_PCT:.0f}% of a CPU",
                               f"ps -o pid,ppid,user,etime,pcpu,comm -p {shlex.quote(p.pid)}"))
    for line in r.failed_services:
        unit = line.split()[0] if line.split() else ""
        if unit and all(c.isalnum() or c in "@._-:\\" for c in unit):
            out.append(Finding("Failed service", unit, "systemd lists it as failed",
                               f"systemctl status {shlex.quote(unit)} --no-pager; "
                               f"journalctl -u {shlex.quote(unit)} -n 50 --no-pager"))
    if r.errors:
        out.append(Finding("Recent errors", f"{len(r.errors)} error-level log lines", "error-level entries in the journal",
                           "journalctl -p err -n 100 --no-pager"))
    return out


def unknowns(r: HostReport) -> list[str]:
    """What the host check could not read (Unknown, never healthy)."""
    out = []
    if not r.disks:
        out.append("disk space (df gave nothing)")
    if not r.inodes:
        out.append("inodes (df -i gave nothing)")
    if r.mem_total_kb is None:
        out.append("memory (/proc/meminfo unreadable)")
    if r.load is None:
        out.append("load (/proc/loadavg unreadable)")
    if not r.processes:
        out.append("processes (ps gave nothing)")
    if not r.listening:
        out.append("listening ports (no ss or netstat, or no permission)")
    return out


def render_text(r: HostReport) -> str:
    lines = [f"Host check of {r.host or '?'} at {r.time or '?'} ({r.kernel or 'unknown kernel'})", ""]
    found = analyze(r)
    if found:
        lines.append("Looks abnormal (this is not a diagnosis; look further with the command shown):")
        for f in found:
            lines += [f"  - {f.what}: {f.value} ({f.why})", f"      next: {f.next_command}"]
    else:
        lines.append("Nothing crossed the host check's thresholds. That is not proof that the host is healthy.")
    unk = unknowns(r)
    if unk:
        lines += ["", "Unknown (could not be read): " + "; ".join(unk)]
    if r.listening:
        lines += ["", f"Listening sockets ({len(r.listening)}):", *("  " + x for x in r.listening[:15])]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# over SSH, read-only, with the user's own SSH setup
# ---------------------------------------------------------------------------

def ssh_argv(host: str, *extra: str) -> list[str]:
    if not host or host.startswith("-") or any(c.isspace() for c in host):
        raise HostCheckError(f"not an SSH host: {host!r}")
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "--", host, *extra]


def run_over_ssh(host: str, runner: Runner = subprocess_runner) -> HostReport:
    r = runner(ssh_argv(host, "sh", "-s"), SCRIPT)
    if r.returncode != 0:
        raise HostCheckError(f"ssh {host} failed (exit {r.returncode}): {redact((r.stderr or r.stdout).strip())[:300]}")
    return parse(r.stdout)


# ---------------------------------------------------------------------------
# five safe practice faults on a VM, each with an undo step and a time limit
# ---------------------------------------------------------------------------

LIMIT_SECONDS = 600
_IMG, _MNT = "/var/tmp/sre-kit-practice.img", "/mnt/sre-kit-practice"


@dataclass(frozen=True)
class VmFault:
    key: str
    title: str
    #: which finding must appear (Finding.what), and text its value must contain
    finding: str
    marker: str
    inject: str
    undo: str


def _loopfs(mkfs_opts: str, fill: str) -> str:
    return (f"set -e; truncate -s 64M {_IMG}; mkfs.ext4 -q -F {mkfs_opts} {_IMG}; mkdir -p {_MNT}; "
            f"mount -o loop {_IMG} {_MNT}; {fill}")


_LOOP_UNDO = f"umount {_MNT} 2>/dev/null; rm -f {_IMG}; rmdir {_MNT} 2>/dev/null; true"
_UNIT = "sre-kit-practice"

VM_FAULTS: tuple[VmFault, ...] = (
    VmFault("full-disk", "a small practice filesystem is filled to 100%", "Disk space", _MNT,
            _loopfs("", f"dd if=/dev/zero of={_MNT}/fill bs=1M 2>/dev/null || true"), _LOOP_UNDO),
    VmFault("no-inodes", "a small practice filesystem runs out of inodes", "Inodes", _MNT,
            _loopfs("-N 1024", f"i=0; while touch {_MNT}/f$i 2>/dev/null; do i=$((i+1)); done; true"), _LOOP_UNDO),
    VmFault("failed-service", "a practice service that exits with an error", "Failed service", f"{_UNIT}-fail",
            f"systemd-run --unit={_UNIT}-fail --property=Restart=no /bin/false; sleep 2; true",
            f"systemctl stop {_UNIT}-fail 2>/dev/null; systemctl reset-failed {_UNIT}-fail 2>/dev/null; true"),
    VmFault("port-conflict", "a second service can't bind port 18080, which another one holds", "Failed service",
            f"{_UNIT}-port2",
            f"systemd-run --unit={_UNIT}-port1 --property=RuntimeMaxSec={LIMIT_SECONDS} python3 -m http.server "
            f"18080 --bind 127.0.0.1; sleep 2; systemd-run --unit={_UNIT}-port2 --property=Restart=no python3 -m "
            "http.server 18080 --bind 127.0.0.1; sleep 3; true",
            f"systemctl stop {_UNIT}-port1 {_UNIT}-port2 2>/dev/null; "
            f"systemctl reset-failed {_UNIT}-port1 {_UNIT}-port2 2>/dev/null; true"),
    VmFault("runaway-process", "a process spins one CPU at 100%", "Busy process", "sh",
            f"systemd-run --unit={_UNIT}-spin --property=RuntimeMaxSec={LIMIT_SECONDS} sh -c 'while :; do :; done'; "
            "sleep 15; true",
            f"systemctl stop {_UNIT}-spin 2>/dev/null; systemctl reset-failed {_UNIT}-spin 2>/dev/null; true"),
)


def matches(f: VmFault, findings: Sequence[Finding]) -> bool:
    return any(x.what == f.finding and f.marker in x.value for x in findings)


@dataclass
class VmRun:
    fault: VmFault
    detected: bool
    detected_after_s: float | None
    said: str
    recovered: bool
    passed: bool
    run_id: int | None = None


@dataclass
class VmPractice:
    host: str
    store: Any
    runner: Runner = subprocess_runner
    clock: Callable[[], float] = time.monotonic
    say: Callable[[str], None] = print
    rng: random.Random = field(default_factory=random.SystemRandom)

    def sudo(self, script: str, *, quiet: bool) -> Result:
        if not quiet:
            self.say(f"$ ssh {self.host} sudo -n sh -c {shlex.quote(script)}")
        return self.runner(ssh_argv(self.host, "sudo", "-n", "sh", "-c", shlex.quote(script)), None)

    def check(self) -> HostReport:
        return run_over_ssh(self.host, self.runner)

    def run(self, key: str | None, *, blind: bool = False, version: str = "") -> VmRun:
        if blind and key:
            raise HostCheckError("blind mode picks the fault itself; leave out --fault")
        f = self.rng.choice(VM_FAULTS) if blind else next((x for x in VM_FAULTS if x.key == key), None)
        if f is None:
            raise HostCheckError(f"unknown fault {key!r}; one of {', '.join(x.key for x in VM_FAULTS)}")
        before = analyze(self.check())
        if matches(f, before):
            raise HostCheckError("the host already shows what this fault would cause; clean it up first")
        start = self.clock()
        said, detected, after = "", False, None
        try:
            r = self.sudo(f.inject, quiet=blind)
            if r.returncode != 0:
                raise HostCheckError(f"the fault could not be set up (exit {r.returncode}): "
                                     f"{redact((r.stderr or r.stdout).strip())[:300]} (passwordless sudo is needed)")
            found = analyze(self.check())
            detected = matches(f, found)
            after = round(self.clock() - start, 1) if detected else None
            said = "; ".join(f"{x.what}: {x.value}" for x in found) or "nothing abnormal"
            self.say(f"Host check said: {said}")
        finally:
            self.sudo(f.undo, quiet=blind)
        if blind:
            self.say(f"The fault was: {f.title}")
        recovered = not matches(f, analyze(self.check()))
        passed = detected and recovered
        run = VmRun(f, detected, after, said, recovered, passed)
        run.run_id = self.store.save_practice_run(
            target="linux-vm", version=version or f"ssh {self.host}", fault=f.key, blind=blind, with_change=None,
            detected_after_s=after, triage_said=said, true_cause=f.title, recovered=recovered, passed=passed,
            data={"group": "host", "service": self.host, "finding": f.finding})
        self.say(("PASS" if passed else "MISS") + f": {f.finding} " + ("flagged" if detected else "not flagged")
                 + ("; undone" if recovered else "; still showing after undo"))
        return run
