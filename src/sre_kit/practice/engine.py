"""One practice run: break something, see whether the kit notices and explains it, undo it.

A run records the target, version, fault, time to detect, what Triage said, the true
cause and whether the target recovered. Misses are saved exactly like passes.

**Blind mode** picks a fault with :class:`random.SystemRandom`, says nothing about which
one until Triage has answered, and keeps the driver's own commands quiet so the terminal
doesn't give it away. Triage is started from the service of the first signal that fired,
never from the fault: the kit gets only what it would get in a real incident. Nothing
here hands Triage the fault system's settings, names or labels.

Detection, scoring and the pass/miss rules are plain Python; the LLM is never used here.
"""

from __future__ import annotations

import random
import secrets
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from sre_kit.models import ChangeEvent, ChangeKind, utcnow


class PracticeError(Exception):
    """A practice run could not start (nothing was broken)."""


@dataclass(frozen=True)
class Fault:
    key: str
    #: what was broken, shown only after Triage answers in blind mode
    title: str
    #: the service the fault hits, as named in the kit's config
    service: str
    #: the signal group that must fire
    group: str
    #: the true cause, in words
    cause: str
    #: a fault that is itself a change (a flag flip, a deploy) can be recorded as a change event
    change_kind: ChangeKind | None = None
    change_diff: str = ""
    #: the change source the event is recorded under
    change_source: str = "manual"


class Driver(Protocol):
    target: str
    #: True in blind mode: the driver must not print its commands
    quiet: bool

    def version(self) -> str: ...
    def faults(self) -> list[Fault]: ...
    def guard(self) -> None: ...
    def inject(self, fault: Fault) -> None: ...
    def undo(self, fault: Fault) -> None: ...


@dataclass
class RunResult:
    target: str
    version: str
    fault: Fault
    blind: bool
    with_change: bool | None
    detected_after_s: float | None
    detected_group: str | None
    detected_service: str | None
    triage_said: str
    verdict: str | None
    triage_ok: bool
    recovered: bool | None
    passed: bool
    reasons: list[str] = field(default_factory=list)
    incident_id: str | None = None
    change_id: str | None = None
    run_id: int | None = None

    def data(self) -> dict[str, Any]:
        return {"group": self.fault.group, "service": self.fault.service, "title": self.fault.title,
                "detected_group": self.detected_group, "detected_service": self.detected_service,
                "verdict": self.verdict, "triage_ok": self.triage_ok, "reasons": self.reasons,
                "incident_id": self.incident_id, "change_id": self.change_id}


Firing = set[tuple[str, str]]


def firing(results: Sequence[Any]) -> Firing:
    return {(r.group, r.service) for r in results if r.state == "firing"}


def observable(results: Sequence[Any]) -> set[tuple[str, str]]:
    """(group, service) pairs with at least one check that has data and isn't firing."""
    return {(r.group, r.service) for r in results if r.state in ("healthy", "warning")}


def choose(faults: Sequence[Fault], key: str | None, blind: bool, rng: random.Random | None = None) -> Fault:
    if blind:
        if key:
            raise PracticeError("blind mode picks the fault itself; leave out --fault")
        if not faults:
            raise PracticeError("no fault can be seen here (every fault's signal group is Unknown or firing)")
        return (rng or random.SystemRandom()).choice(list(faults))
    for f in faults:
        if f.key == key:
            return f
    raise PracticeError(f"unknown fault {key!r}; one of {', '.join(f.key for f in faults)}" if key else
                        "name a fault with --fault, or use --blind")


def change_event(fault: Fault, target: str, at: datetime, blind: bool) -> ChangeEvent:
    """The change event for a fault that is a change. In blind mode the diff doesn't name it."""
    assert fault.change_kind is not None
    diff = f"{fault.change_kind.value.replace('_', ' ')} changed on {fault.service}" if blind else fault.change_diff
    return ChangeEvent(id=f"practice-{secrets.token_hex(6)}", timestamp=at, source=fault.change_source,
                       service=fault.service, kind=fault.change_kind, diff_summary=diff,
                       metadata={"practice_target": target})


def describe(bundle: Any) -> tuple[str, str | None, set[str], str | None]:
    """(what Triage said, its verdict, the groups it saw fire, the change it named)."""
    if bundle is None:
        return "Triage returned nothing", None, set(), None
    groups = {g.group for g in bundle.symptom.groups if g.state == "fired"} if bundle.symptom else set()
    text = {"likely_change": f"Likely change {bundle.likely_change_id}",
            "no_likely_change": "No likely change found",
            "not_enough_data": "Not enough data"}.get(bundle.verdict, bundle.verdict)
    head = bundle.symptom.headline if bundle.symptom else ""
    return (f"{text}; symptom: {head}" if head else text), bundle.verdict, groups, bundle.likely_change_id


def score(fault: Fault, *, detected_group: str | None, triage_service: str | None, verdict: str | None,
          groups: set[str], named_change: Any, recorded: ChangeEvent | None, injected_at: datetime,
          recovered: bool | None) -> tuple[bool, bool, list[str]]:
    """(triage correct, passed, reasons). Fixed rules, the same for every target."""
    reasons: list[str] = []
    detected = detected_group == fault.group
    reasons.append(f"detection: {fault.group} " + ("fired" if detected else "did not fire"))
    ok = True
    if triage_service != fault.service:
        ok = False
        reasons.append(f"triage looked at {triage_service or 'nothing'}, the fault hit {fault.service}")
    if fault.group not in groups:
        ok = False
        reasons.append(f"triage's symptom did not include {fault.group}")
    if recorded is not None:
        if verdict == "likely_change" and getattr(named_change, "id", None) == recorded.id:
            reasons.append("triage named the recorded change")
        else:
            ok = False
            reasons.append("triage did not name the recorded change")
    elif verdict == "no_likely_change":
        reasons.append("no change was recorded and triage said No likely change found")
    elif verdict == "likely_change" and named_change is not None and named_change.service == fault.service \
            and named_change.timestamp >= injected_at:
        reasons.append("triage named a change the fault itself made, picked up by a change source")
    else:
        ok = False
        reasons.append(f"no change was recorded, but triage said {verdict or 'nothing'}")
    if recovered is None:
        reasons.append("recovery not checked")
    else:
        reasons.append("recovered" if recovered else "did not recover in time")
    return ok, bool(detected and ok and recovered), reasons


@dataclass
class Practice:
    """Runs faults on one target against the kit's runtime (signals, triage, store, changes)."""

    driver: Driver
    rt: Any
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    say: Callable[[str], None] = print
    rng: random.Random = field(default_factory=random.SystemRandom)
    detect_timeout: float = 900
    recover_timeout: float = 900
    poll: float = 15
    actor: str = "practice"

    def evaluate(self) -> list[Any]:
        return self.rt.signal_engine().evaluate(utcnow())

    def candidates(self, baseline: Sequence[Any]) -> list[Fault]:
        """Faults whose signal group can be seen here and isn't already firing."""
        seen, fired = observable(baseline), firing(baseline)
        return [f for f in self.driver.faults() if (f.group, f.service) in seen and (f.group, f.service) not in fired]

    def run(self, *, fault: str | None = None, blind: bool = False, with_change: bool | None = None) -> RunResult:
        self.driver.guard()
        baseline = self.evaluate()
        before = firing(baseline)
        if before:
            raise PracticeError("something is already firing before the run ("
                                + ", ".join(sorted(f"{g} on {s}" for g, s in before))
                                + "); wait until it is healthy so a detection means something")
        pool = self.candidates(baseline)
        f = choose(pool if blind else self.driver.faults(), fault, blind, self.rng)
        if not blind and f not in pool:
            raise PracticeError(f"{f.group} on {f.service} can't be seen here (Unknown or not configured), "
                                "so this fault can't be detected")
        if with_change and f.change_kind is None:
            raise PracticeError(f"{f.key} is not a change, so there is no change event to record")
        self.driver.quiet = blind
        version = self.driver.version()
        self.say(f"Practice on {self.driver.target} ({version}): " +
                 ("a fault was chosen at random and stays hidden until Triage answers" if blind else f.title))
        injected_at = utcnow()
        start = self.clock()
        recorded: ChangeEvent | None = None
        detected_after = detected_group = detected_service = None
        triage_said, verdict, groups, named, incident_id = "not run: nothing fired", None, set(), None, None
        recovered: bool | None = None
        try:
            self.driver.inject(f)
            if with_change:
                recorded = change_event(f, self.driver.target, injected_at, blind)
                self.rt.changes().add([recorded])
                self.say(f"recorded change event {recorded.id}")
            first: tuple[str, str] | None = None
            while True:
                now = firing(self.evaluate()) - before
                if now and first is None:
                    first = sorted(now)[0]
                if (f.group, f.service) in now:
                    detected_after, detected_group, detected_service = self.clock() - start, f.group, f.service
                    break
                if self.clock() - start >= self.detect_timeout:
                    if first:
                        detected_group, detected_service = first
                    break
                self.sleep(self.poll)
            # Triage starts from what fired first, as a responder would: never from the fault
            service = (first or (detected_group, detected_service))[1]
            if service:
                from sre_kit.triage_actions import start_from_service

                rec = start_from_service(self.rt.store, self.rt.config, service=service, at=utcnow(),
                                         actor=self.actor, title=f"Practice run on {self.driver.target}")
                incident_id = rec.id
                bundle = self.rt.triage(incident_id, actor=self.actor, llm=False)
                triage_said, verdict, groups, change_id = describe(bundle)
                named = next((c.change for c in getattr(bundle, "candidates", []) if c.change.id == change_id), None)
                self.say(f"Triage said: {triage_said}")
        finally:
            self.driver.undo(f)
            self.driver.quiet = False
        if blind:
            self.say(f"The fault was: {f.title} (on {f.service}; cause: {f.cause})")
        rstart = self.clock()
        while True:
            if not (firing(self.evaluate()) - before):
                recovered = True
                break
            if self.clock() - rstart >= self.recover_timeout:
                recovered = False
                break
            self.sleep(self.poll)
        triage_service = (first or (None, None))[1] if service else None
        ok, passed, reasons = score(f, detected_group=detected_group if detected_after is not None else None,
                                    triage_service=triage_service, verdict=verdict, groups=groups,
                                    named_change=named, recorded=recorded, injected_at=injected_at,
                                    recovered=recovered)
        res = RunResult(self.driver.target, version, f, blind, with_change if f.change_kind else None,
                        None if detected_after is None else round(detected_after, 1), detected_group,
                        detected_service, triage_said, verdict, ok, recovered, passed, reasons, incident_id,
                        recorded.id if recorded else None)
        res.run_id = self.rt.store.save_practice_run(
            target=res.target, version=version, fault=f.key, blind=blind, with_change=res.with_change,
            detected_after_s=res.detected_after_s, triage_said=triage_said, true_cause=f.cause,
            recovered=recovered, passed=passed, data=res.data())
        self.say(("PASS" if passed else "MISS") + ": " + "; ".join(reasons))
        return res
