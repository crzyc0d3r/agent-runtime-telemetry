"""The system of record: an append-only JSONL file plus the queries you ask of it.

Nothing here is clever, and that is the point. Every event is written as one
JSON line the moment it is normalized, so the execution trail exists *before*
any incident response begins rather than being reconstructed from artifacts
afterwards. The collector never rewrites or compacts the file.

The questions an investigation asks are all answered from the same record:
which agent executed this command, what session it belonged to, whether it was
approved, what files it touched, and what happened immediately before and after.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Sequence

from .schema import Event, read_jsonl

DEFAULT_PATH = Path(os.environ.get("AGENT_TELEMETRY_PATH", "~/.agent-telemetry/runtime.jsonl")).expanduser()


class Collector:
    """Append events to a JSONL record and read them back."""

    def __init__(self, path: Path = DEFAULT_PATH) -> None:
        self.path = Path(path)

    # -- writing -----------------------------------------------------------

    def record(self, event: Event) -> Event:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(event.to_json() + "\n")
        return event

    def record_many(self, events: Iterable[Event]) -> int:
        count = 0
        for event in events:
            self.record(event)
            count += 1
        return count

    # -- reading -----------------------------------------------------------

    def events(self) -> List[Event]:
        if not self.path.is_file():
            return []
        with self.path.open("r", encoding="utf-8") as handle:
            return read_jsonl(handle)

    def tail(self, n: int = 20) -> List[Event]:
        return self.events()[-max(0, n):]

    def session(self, session_id: str) -> List[Event]:
        return [e for e in self.events() if e.session_id == session_id]

    def sessions(self) -> Dict[str, List[Event]]:
        grouped: Dict[str, List[Event]] = {}
        for event in self.events():
            grouped.setdefault(event.session_id, []).append(event)
        return grouped

    def follow(self, start_offset: int = 0) -> Iterator[Event]:
        """Yield events appended after ``start_offset`` bytes; used by the dashboard."""
        if not self.path.is_file():
            return iter(())
        # Binary mode, because the offset is a byte position from ``size()``.
        with self.path.open("rb") as handle:
            handle.seek(start_offset)
            text = handle.read().decode("utf-8")
        return iter(read_jsonl(text.splitlines()))

    def size(self) -> int:
        return self.path.stat().st_size if self.path.is_file() else 0


def context_window(events: Sequence[Event], index: int, before: int = 2, after: int = 2) -> List[Event]:
    """The events immediately around ``index`` within the same session.

    "What happened immediately before and after?" is the question that turns an
    isolated unremarkable action into part of a pattern.
    """
    if not events or index < 0 or index >= len(events):
        return []
    session_id = events[index].session_id
    same = [(i, e) for i, e in enumerate(events) if e.session_id == session_id]
    position = next(k for k, (i, _) in enumerate(same) if i == index)
    lo = max(0, position - before)
    hi = min(len(same), position + after + 1)
    return [e for _, e in same[lo:hi]]


def find_event(events: Sequence[Event], event_id: str) -> Optional[int]:
    for index, event in enumerate(events):
        if event.event_id == event_id:
            return index
    return None
