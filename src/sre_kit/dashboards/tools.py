"""The seven tools: menu number, name, standalone port and the question each answers."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ToolSpec:
    key: str
    name: str
    #: port when the tool runs alone (``sre-kit ui <tool>``)
    port: int
    question: str
    #: the tool a finished item moves on to ("Next: Triage")
    next: str | None = None
    #: position in the console menu (1-6); Response has none
    number: int | None = None

    @property
    def label(self) -> str:
        """The tool's number and name, as in the menu and its main heading."""
        return f"{self.number} {self.name}" if self.number else self.name


TOOLS: list[ToolSpec] = [
    ToolSpec("detection", "Detection", 8001, "Is something wrong, and how urgent is it?", next="triage", number=1),
    ToolSpec("triage", "Triage", 8002, "What is failing, where, since when, and what changed?", next="mitigation",
             number=2),
    ToolSpec("mitigation", "Mitigation", 8003, "How do we stop the harm safely?", next="learning", number=3),
    ToolSpec("learning", "Learning", 8004, "What happened, and what will we change?", next="prevention", number=4),
    ToolSpec("prevention", "Prevention", 8005, "What can we catch before it ships?", next="verification", number=5),
    ToolSpec("verification", "Verification", 8006, "Would we really catch and fix it next time?", number=6),
    ToolSpec("response", "Response", 8007, "Who is on it, who needs to know, and what happens next?"),
]
BY_KEY = {t.key: t for t in TOOLS}

#: the console that joins every tool under one address
CONSOLE = ToolSpec("console", "Incident Console", 8000, "Where is every incident, and what needs attention?")


def built_tools() -> list[ToolSpec]:
    """Tools whose dashboard exists in this version."""
    from sre_kit.dashboards import APPS

    return [t for t in TOOLS if t.key in APPS]


def is_built(key: str) -> bool:
    from sre_kit.dashboards import APPS

    return key in APPS
