"""One event model for every agent harness.

The problem this schema solves: every harness represents agent activity
differently. The same underlying action can appear as a tool invocation in one
system, a shell execution in another, or be buried inside an OpenTelemetry span.
Security logic that has to understand each of those separately never keeps up.

So every adapter maps its harness-specific telemetry into this one record, and
investigations and detection rules operate on the same fields everywhere. Two
fields carry most of the weight:

``action``
    What actually happened, from a small closed vocabulary such as
    ``tool.invoked``, ``command.executed``, ``file.modified`` or
    ``approval.allowed``. A rule can ask "did a command execute?" without knowing
    which harness ran it.

``fidelity``
    How we know. ``observed`` means the runtime reported the action directly
    through a structured integration (a hook, a plugin, a span). ``inferred``
    means it was derived from less direct evidence such as a log pattern. The
    distinction matters the moment telemetry becomes detection logic: a rule can
    require not just that an approval appears to have happened, but that the
    runtime itself reported it.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional

ACTIONS = (
    "session.started",
    "session.ended",
    "model.called",
    "tool.invoked",
    "command.executed",
    "file.read",
    "file.modified",
    "approval.requested",
    "approval.allowed",
    "approval.denied",
    "network.request",
)
"""The normalized action vocabulary. Adapters must map into this set."""

FIDELITIES = ("observed", "inferred")

SCHEMA_VERSION = "1.0"


class SchemaError(ValueError):
    """Raised when an event does not conform to the normalized schema."""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass
class Event:
    """A single normalized runtime event."""

    action: str
    session_id: str
    harness: str
    fidelity: str = "observed"
    timestamp: str = field(default_factory=now_iso)
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    actor: str = ""
    """Who performed the action: an agent or model identifier when known."""

    detail: Dict[str, Any] = field(default_factory=dict)
    """Action-specific fields, e.g. ``command.line``, ``file.path``, ``tool.name``."""

    source: Dict[str, Any] = field(default_factory=dict)
    """Provenance: which adapter produced the event and from what raw event type."""

    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        validate(self)

    # -- serialisation -----------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Event":
        allowed = {f for f in cls.__dataclass_fields__}
        unknown = set(data) - allowed
        if unknown:
            raise SchemaError(f"unknown event field(s): {sorted(unknown)}")
        return cls(**dict(data))

    @classmethod
    def from_json(cls, line: str) -> "Event":
        return cls.from_dict(json.loads(line))

    # -- matching ----------------------------------------------------------

    def flat(self) -> Dict[str, Any]:
        """The event as dotted keys, which is what rules match against.

        ``event.action``, ``event.fidelity``, ``session.id``, ``harness.name``
        and ``actor`` are always present; ``detail`` keys are exposed as-is
        (they are already dotted, e.g. ``command.line``); ``source`` keys are
        prefixed with ``source.``.
        """
        flat: Dict[str, Any] = {
            "event.id": self.event_id,
            "event.action": self.action,
            "event.fidelity": self.fidelity,
            "event.timestamp": self.timestamp,
            "session.id": self.session_id,
            "harness.name": self.harness,
            "actor": self.actor,
        }
        for key, value in self.detail.items():
            flat[key] = value
        for key, value in self.source.items():
            flat[f"source.{key}"] = value
        return flat


def validate(event: Event) -> None:
    if event.action not in ACTIONS:
        raise SchemaError(f"unknown action {event.action!r}; expected one of {ACTIONS}")
    if event.fidelity not in FIDELITIES:
        raise SchemaError(f"unknown fidelity {event.fidelity!r}; expected one of {FIDELITIES}")
    if not event.session_id:
        raise SchemaError("session_id is required")
    if not event.harness:
        raise SchemaError("harness is required")
    if not isinstance(event.detail, dict) or not isinstance(event.source, dict):
        raise SchemaError("detail and source must be mappings")


def read_jsonl(lines: Iterable[str]) -> List[Event]:
    """Parse JSONL text into events, skipping blank lines."""
    events: List[Event] = []
    for line in lines:
        line = line.strip()
        if line:
            events.append(Event.from_json(line))
    return events


def summarize(event: Event, width: int = 60) -> str:
    """One readable line per event, for terminals and the dashboard."""
    what: Optional[str] = None
    detail = event.detail
    if event.action == "command.executed":
        what = str(detail.get("command.line", ""))
    elif event.action in ("file.read", "file.modified"):
        what = str(detail.get("file.path", ""))
    elif event.action == "tool.invoked":
        what = str(detail.get("tool.name", ""))
    elif event.action == "model.called":
        what = str(detail.get("model.name", ""))
    elif event.action.startswith("approval."):
        what = str(detail.get("approval.subject", ""))
    elif event.action == "network.request":
        what = str(detail.get("network.url", ""))
    what = (what or "")[:width]
    return f"{event.timestamp}  {event.session_id[:8]}  {event.harness:<12} {event.action:<18} {event.fidelity:<8} {what}"
