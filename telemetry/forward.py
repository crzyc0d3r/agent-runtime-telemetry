"""Forward normalized events to the security stack you already run.

The local record is the default and it is always written. Forwarding is
additive: the same normalized events can be sent downstream to a SIEM, a data
lake or a detection pipeline, and because normalization happened *before* the
events left the machine, the destination receives one event shape for every
harness instead of a new collection model per agent runtime.

Credentials come from the environment, never from files in this repository:

``SPLUNK_HEC_URL``     e.g. https://splunk.company.com:8088
``SPLUNK_HEC_TOKEN``   the HTTP Event Collector token

Every forwarder supports ``dry_run``, which builds the exact payload without
opening a connection, so the mapping can be tested offline.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence

from .schema import Event


@dataclass
class ForwardResult:
    destination: str
    sent: int
    dry_run: bool
    payload: Optional[str] = None
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None


class Forwarder:
    name = "forwarder"

    def send(self, events: Sequence[Event], dry_run: bool = False) -> ForwardResult:
        raise NotImplementedError


class ConsoleForwarder(Forwarder):
    """Write events as JSON lines to stdout; useful behind a pipe."""

    name = "console"

    def __init__(self, stream=None) -> None:
        self.stream = stream or sys.stdout

    def send(self, events: Sequence[Event], dry_run: bool = False) -> ForwardResult:
        payload = "\n".join(e.to_json() for e in events)
        if not dry_run and payload:
            self.stream.write(payload + "\n")
        return ForwardResult(self.name, len(events), dry_run, payload)


class SplunkHECForwarder(Forwarder):
    """Splunk HTTP Event Collector, one JSON object per event, newline separated."""

    name = "splunk-hec"

    def __init__(self, url: Optional[str] = None, token: Optional[str] = None,
                 source: str = "agent-runtime-telemetry", sourcetype: str = "_json",
                 timeout: float = 10.0) -> None:
        self.url = (url or os.environ.get("SPLUNK_HEC_URL", "")).rstrip("/")
        self.token = token or os.environ.get("SPLUNK_HEC_TOKEN", "")
        self.source = source
        self.sourcetype = sourcetype
        self.timeout = timeout

    def build_payload(self, events: Iterable[Event]) -> str:
        records: List[Dict[str, Any]] = []
        for event in events:
            records.append({
                "time": _epoch(event.timestamp),
                "host": event.harness,
                "source": self.source,
                "sourcetype": self.sourcetype,
                "event": event.to_dict(),
            })
        return "\n".join(json.dumps(r, separators=(",", ":")) for r in records)

    def send(self, events: Sequence[Event], dry_run: bool = False) -> ForwardResult:
        payload = self.build_payload(events)
        if dry_run:
            return ForwardResult(self.name, len(events), True, payload)
        if not self.url or not self.token:
            return ForwardResult(self.name, 0, False, None,
                                 "SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN must be set")
        request = urllib.request.Request(
            f"{self.url}/services/collector/event",
            data=payload.encode("utf-8"),
            headers={"Authorization": f"Splunk {self.token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                response.read()
        except (urllib.error.URLError, OSError) as exc:
            return ForwardResult(self.name, 0, False, None, f"{type(exc).__name__}: {exc}")
        return ForwardResult(self.name, len(events), False, None)


class FileForwarder(Forwarder):
    """Append to a second JSONL file, e.g. a mounted bucket or a log shipper's spool."""

    name = "file"

    def __init__(self, path: str) -> None:
        self.path = path

    def send(self, events: Sequence[Event], dry_run: bool = False) -> ForwardResult:
        payload = "\n".join(e.to_json() for e in events)
        if not dry_run and payload:
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(payload + "\n")
        return ForwardResult(self.name, len(events), dry_run, payload)


def _epoch(timestamp: str) -> float:
    from datetime import datetime

    text = timestamp.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return 0.0
