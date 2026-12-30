"""Who is on call: rotations, time zones, daylight saving, overrides and swaps, and gaps in cover.

All times are computed in UTC and shown in each rotation's and person's own time zone.
A shift that lasts whole days hands over at the same *local* time on both sides of a
daylight-saving change (so a 24-hour shift can last 23 or 25 real hours). Shorter
shifts count real hours. A local start time that does not exist (in the spring-forward
gap) is read as the moment just after the clocks change.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from sre_kit.config import ResponseConfig, RotationConfig

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
GAP_STEP = timedelta(minutes=15)


@dataclass(frozen=True)
class Override:
    """Someone covers a rotation for a while (a swap is two overrides sharing ``swap_id``)."""

    id: int
    rotation: str
    person: str
    start: datetime
    end: datetime
    reason: str = ""
    swap_id: str | None = None


@dataclass(frozen=True)
class OnCall:
    rotation: str
    person: str | None
    #: "rotation", "override" or "swap"; for nobody: "empty", "outside hours" or "before start"
    source: str
    since: datetime | None
    until: datetime | None


def _local(naive: datetime, tz: ZoneInfo) -> datetime:
    """A wall-clock time in ``tz`` as UTC (a time in the spring-forward gap moves past the gap)."""
    aware = naive.replace(tzinfo=tz)
    back = aware.astimezone(timezone.utc).astimezone(tz).replace(tzinfo=None)
    if back != naive:  # it does not exist: use the moment the clocks jump
        aware = naive.replace(tzinfo=tz, fold=1)
    return aware.astimezone(timezone.utc)


def _start(rot: RotationConfig) -> datetime:
    return datetime.fromisoformat(rot.start.replace(" ", "T"))


def boundary(rot: RotationConfig, k: int) -> datetime:
    """When shift ``k`` begins (UTC). Shift 0 begins at ``start``."""
    tz = ZoneInfo(rot.timezone)
    start = _start(rot)
    if rot.shift_hours % 24 == 0:
        return _local(start + timedelta(days=k * rot.shift_hours // 24), tz)
    return _local(start, tz) + timedelta(hours=k * rot.shift_hours)


def shift_index(rot: RotationConfig, when: datetime) -> int:
    """The shift that contains ``when``."""
    first = boundary(rot, 0)
    k = int((when - first).total_seconds() // (rot.shift_hours * 3600))
    while boundary(rot, k) > when:
        k -= 1
    while boundary(rot, k + 1) <= when:
        k += 1
    return k


def _window(rot: RotationConfig) -> tuple[time, time] | None:
    if not rot.hours:
        return None
    a, b = rot.hours.split("-")
    return time.fromisoformat(a), time.fromisoformat(b)


def covers(rot: RotationConfig, when: datetime) -> bool:
    """True when ``when`` is inside the rotation's cover hours and days."""
    local = when.astimezone(ZoneInfo(rot.timezone))
    win = _window(rot)
    day = DAYS[local.weekday()]
    if win is None:
        return not rot.days or day in rot.days
    a, b = win
    t = local.time().replace(tzinfo=None)
    if a <= b:
        inside, day_of = a <= t < b, day
    else:  # overnight, e.g. 22:00-06:00: the early hours belong to the day before
        inside = t >= a or t < b
        day_of = day if t >= a else DAYS[(local.weekday() - 1) % 7]
    return inside and (not rot.days or day_of in rot.days)


def _edges(rot: RotationConfig, after: datetime, horizon: datetime) -> list[datetime]:
    """The times after ``after`` (until ``horizon``) when cover hours start or stop."""
    win = _window(rot)
    tz = ZoneInfo(rot.timezone)
    if win is None and not rot.days:
        return []
    out = []
    day = after.astimezone(tz).date() - timedelta(days=1)
    while True:
        times = [time(0, 0)] + ([win[0], win[1]] if win else [])
        for t in times:
            u = _local(datetime.combine(day, t), tz)
            if after < u <= horizon:
                out.append(u)
        day += timedelta(days=1)
        if _local(datetime.combine(day, time(0, 0)), tz) > horizon:
            return sorted(set(out))


def _active(overrides: list[Override], rotation: str, when: datetime) -> Override | None:
    """The newest override covering ``when`` (a later override wins)."""
    hits = [o for o in overrides if o.rotation == rotation and o.start <= when < o.end]
    return max(hits, key=lambda o: o.id) if hits else None


def person_at(cfg: ResponseConfig, rotation: str, when: datetime, overrides: list[Override]) -> tuple[str | None, str]:
    """Who covers ``rotation`` at ``when``, and why."""
    rot = cfg.rotations[rotation]
    o = _active(overrides, rotation, when)
    if o is not None:
        return o.person, "swap" if o.swap_id else "override"
    if not rot.members:
        return None, "empty"
    if when < boundary(rot, 0):
        return None, "before start"
    if not covers(rot, when):
        return None, "outside hours"
    return rot.members[shift_index(rot, when) % len(rot.members)], "rotation"


def _changes(cfg: ResponseConfig, rotation: str, after: datetime, horizon: datetime,
             overrides: list[Override]) -> list[datetime]:
    """Every time after ``after`` when the answer to ``person_at`` may change."""
    rot = cfg.rotations[rotation]
    out = set(_edges(rot, after, horizon))
    for o in overrides:
        if o.rotation == rotation:
            out.update(t for t in (o.start, o.end) if after < t <= horizon)
    if rot.members:
        k = shift_index(rot, after) if after >= boundary(rot, 0) else -1
        while True:
            k += 1
            b = boundary(rot, k)
            if b > horizon:
                break
            if b > after:
                out.add(b)
    return sorted(out)


def who(cfg: ResponseConfig, rotation: str, when: datetime, overrides: list[Override],
        horizon_days: int = 35) -> tuple[OnCall, OnCall | None]:
    """Who is on call now, and the next different answer (a person or a gap), within ``horizon_days``."""
    horizon = when + timedelta(days=horizon_days)
    person, source = person_at(cfg, rotation, when, overrides)
    changes = _changes(cfg, rotation, when - timedelta(days=horizon_days), when, overrides)
    since = changes[-1] if changes else None
    nxt = None
    until = None
    for t in _changes(cfg, rotation, when, horizon, overrides):
        p, s = person_at(cfg, rotation, t, overrides)
        if (p, s if p is None else "") != (person, source if person is None else ""):
            if until is None:
                until = t
            later = [x for x in _changes(cfg, rotation, t, horizon, overrides)
                     if person_at(cfg, rotation, x, overrides)[0] != p
                     or (p is None and person_at(cfg, rotation, x, overrides)[1] != s)]
            nxt = OnCall(rotation, p, s, t, later[0] if later else None)
            break
    return OnCall(rotation, person, source, since, until), nxt


def resolve_targets(cfg: ResponseConfig, targets: list[str], when: datetime,
                    overrides: list[Override]) -> tuple[list[str], list[str]]:
    """The people an escalation step pages at ``when`` (in order, no repeats), and why any target was empty."""
    people, empty = [], []
    for t in targets:
        kind, _, key = t.partition(":")
        if kind == "person":
            p = key if key in cfg.people else None
            why = "unknown person"
        else:
            p, why = person_at(cfg, key, when, overrides) if key in cfg.rotations else (None, "unknown rotation")
        if p is None:
            empty.append(f"{t}: {_why(why)}")
        elif p not in people:
            people.append(p)
    return people, empty


def _why(source: str) -> str:
    return {"empty": "the rotation has no members", "outside hours": "outside its cover hours",
            "before start": "the rotation has not started yet"}.get(source, source)


def reachable(cfg: ResponseConfig, person: str) -> list[str]:
    """The channels that can actually reach ``person`` (they have the contact detail it needs)."""
    p = cfg.people[person]
    need = {"ntfy": p.ntfy_topic, "email": p.email, "sms": p.phone, "voice": p.phone}
    return [c for c in p.channels if need.get(c)]


def gaps(cfg: ResponseConfig, start: datetime, overrides: list[Override], days: int = 7) -> list[dict[str, Any]]:
    """Times in the next ``days`` when nobody would be paged.

    Per rotation: when it has nobody. For the escalation policy: when its first step has nobody
    (the page would wait for the next step). For people: on call but with no channel that reaches them.
    """
    end = start + timedelta(days=days)
    out: list[dict[str, Any]] = []

    step_s = int(GAP_STEP.total_seconds())
    first = datetime.fromtimestamp(int(start.timestamp()) // step_s * step_s, tz=start.tzinfo or timezone.utc)

    def scan(name: str, kind: str, empty_at) -> None:  # noqa: ANN001
        # samples sit on 15-minute marks, so shift changes on the hour or quarter are exact
        t, run_start, reason = first, None, ""
        while t < end:
            why = empty_at(t)
            if why and run_start is None:
                run_start, reason = t, why
            elif not why and run_start is not None:
                out.append({"kind": kind, "name": name, "start": max(run_start, start), "end": t, "reason": reason})
                run_start = None
            t += GAP_STEP
        if run_start is not None:
            out.append({"kind": kind, "name": name, "start": max(run_start, start), "end": end, "reason": reason})

    for name in cfg.rotations:
        def rot_empty(t: datetime, name: str = name) -> str:
            p, s = person_at(cfg, name, t, overrides)
            if p is None:
                return _why(s)
            return "" if reachable(cfg, p) else f"{cfg.people[p].name} is on call but no page channel reaches them"
        scan(name, "rotation", rot_empty)
    if cfg.escalation:
        def first_empty(t: datetime) -> str:
            people, empty = resolve_targets(cfg, cfg.escalation[0].targets, t, overrides)
            if not any(reachable(cfg, p) for p in people):
                return "; ".join(empty) or "nobody on the first step can be reached"
            return ""
        scan("first escalation step", "policy", first_empty)
    return out


def local_text(when: datetime | None, tz: str) -> str | None:
    """``when`` in a time zone, with the zone's abbreviation (so daylight saving is visible)."""
    if when is None:
        return None
    t = when.astimezone(ZoneInfo(tz))
    return t.strftime("%a %d %b %H:%M ") + (t.tzname() or tz)
