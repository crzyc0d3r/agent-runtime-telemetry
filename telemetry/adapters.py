"""Harness adapters: from what a runtime emits to the normalized schema.

Each adapter knows one harness's native telemetry and produces
:class:`~telemetry.schema.Event` records. The rule of the house is that an
adapter decides the *fidelity* honestly:

* If the harness told us directly, through a hook payload, a plugin callback or
  a span, the event is ``observed``.
* If we worked it out from a log line or a heuristic, it is ``inferred``.

Three adapters ship, covering the three ways activity usually reaches us:

``ClaudeCodeHookAdapter``
    Consumes the JSON payloads Claude Code passes to its lifecycle hooks
    (``PreToolUse``, ``PostToolUse``, ``PermissionRequest``, ``SessionStart``,
    ``Stop``). Tool names are mapped to actions: ``Bash`` becomes
    ``command.executed``, ``Edit``/``Write`` become ``file.modified``, ``Read``
    becomes ``file.read``, anything else is ``tool.invoked``.

``OpenTelemetrySpanAdapter``
    Consumes span dictionaries in the shape the OpenTelemetry SDK exports (name,
    attributes, start time), using GenAI semantic-convention attributes for
    model calls and ``process.command_line`` for executions.

``ShellLogAdapter``
    Consumes plain text lines from a shell audit log. Nothing structured tells us
    what happened, so every event it produces is ``inferred``.

Adding a harness means adding one class with a ``normalize(raw)`` method that
returns a list of events. Nothing downstream changes.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Mapping

from .schema import Event, now_iso

CLAUDE_CODE_TOOL_ACTIONS = {
    "Bash": "command.executed",
    "Edit": "file.modified",
    "MultiEdit": "file.modified",
    "Write": "file.modified",
    "NotebookEdit": "file.modified",
    "Read": "file.read",
    "Glob": "file.read",
    "Grep": "file.read",
    "WebFetch": "network.request",
    "WebSearch": "network.request",
}


class Adapter:
    """Interface every harness adapter implements."""

    harness = "unknown"

    def normalize(self, raw: Any) -> List[Event]:
        raise NotImplementedError

    def normalize_many(self, raws: Iterable[Any]) -> List[Event]:
        events: List[Event] = []
        for raw in raws:
            events.extend(self.normalize(raw))
        return events

    def _source(self, raw_type: str) -> Dict[str, Any]:
        return {"adapter": type(self).__name__, "raw_type": raw_type}


class ClaudeCodeHookAdapter(Adapter):
    """Normalize Claude Code hook payloads."""

    harness = "claude-code"

    def normalize(self, raw: Mapping[str, Any]) -> List[Event]:
        hook = str(raw.get("hook_event_name", ""))
        session_id = str(raw.get("session_id", "")) or "unknown-session"
        timestamp = str(raw.get("timestamp") or now_iso())
        actor = str(raw.get("model") or raw.get("agent") or "claude-code")
        common = dict(session_id=session_id, harness=self.harness, timestamp=timestamp,
                      actor=actor, fidelity="observed")

        if hook == "SessionStart":
            return [Event(action="session.started", detail={"session.cwd": str(raw.get("cwd", ""))},
                          source=self._source(hook), **common)]
        if hook in ("Stop", "SessionEnd"):
            return [Event(action="session.ended", detail={}, source=self._source(hook), **common)]
        if hook == "PermissionRequest":
            decision = str(raw.get("decision", "requested")).lower()
            action = {"allow": "approval.allowed", "allowed": "approval.allowed",
                      "deny": "approval.denied", "denied": "approval.denied"}.get(decision, "approval.requested")
            return [Event(action=action, source=self._source(hook), **common,
                          detail={"approval.subject": str(raw.get("tool_name", "")),
                                  "approval.decision": decision,
                                  "approval.reason": str(raw.get("reason", ""))})]
        if hook in ("PreToolUse", "PostToolUse"):
            return self._tool_events(raw, hook, common)
        return []

    def _tool_events(self, raw: Mapping[str, Any], hook: str, common: Dict[str, Any]) -> List[Event]:
        tool = str(raw.get("tool_name", ""))
        tool_input: Mapping[str, Any] = raw.get("tool_input") or {}
        events: List[Event] = [Event(action="tool.invoked", source=self._source(hook), **common,
                                     detail={"tool.name": tool, "tool.phase": "pre" if hook == "PreToolUse" else "post",
                                             "tool.arguments": _compact(tool_input)})]
        # The specific action is recorded once, when the tool has actually run.
        if hook != "PostToolUse":
            return events
        action = CLAUDE_CODE_TOOL_ACTIONS.get(tool)
        if action == "command.executed":
            detail: Dict[str, Any] = {"command.line": str(tool_input.get("command", ""))}
            response = raw.get("tool_response")
            if isinstance(response, Mapping):
                if "exit_code" in response:
                    detail["command.exit_code"] = response.get("exit_code")
                if "stdout" in response:
                    detail["command.stdout_chars"] = len(str(response.get("stdout", "")))
            events.append(Event(action=action, source=self._source(hook), detail=detail, **common))
        elif action in ("file.modified", "file.read"):
            path = tool_input.get("file_path") or tool_input.get("path") or tool_input.get("notebook_path") or ""
            detail = {"file.path": str(path)}
            if action == "file.modified" and "old_string" in tool_input:
                detail["file.change"] = "edit"
            elif action == "file.modified":
                detail["file.change"] = "write"
            events.append(Event(action=action, source=self._source(hook), detail=detail, **common))
        elif action == "network.request":
            events.append(Event(action=action, source=self._source(hook), **common,
                                detail={"network.url": str(tool_input.get("url") or tool_input.get("query", ""))}))
        return events


class OpenTelemetrySpanAdapter(Adapter):
    """Normalize exported OpenTelemetry spans (as dictionaries)."""

    harness = "otel"

    def normalize(self, raw: Mapping[str, Any]) -> List[Event]:
        attrs: Mapping[str, Any] = raw.get("attributes") or {}
        session_id = str(attrs.get("session.id") or attrs.get("gen_ai.conversation.id")
                         or raw.get("trace_id") or "unknown-session")
        timestamp = str(raw.get("start_time") or raw.get("timestamp") or now_iso())
        actor = str(attrs.get("gen_ai.request.model") or attrs.get("gen_ai.agent.name") or "")
        name = str(raw.get("name", ""))
        common = dict(session_id=session_id, harness=str(attrs.get("harness.name") or self.harness),
                      timestamp=timestamp, actor=actor, fidelity="observed")
        source = self._source(name)

        if attrs.get("gen_ai.operation.name") in ("chat", "text_completion", "generate_content"):
            return [Event(action="model.called", source=source, **common,
                          detail={"model.name": str(attrs.get("gen_ai.request.model", "")),
                                  "model.input_tokens": attrs.get("gen_ai.usage.input_tokens"),
                                  "model.output_tokens": attrs.get("gen_ai.usage.output_tokens")})]
        if "process.command_line" in attrs or "process.command" in attrs:
            line = str(attrs.get("process.command_line") or attrs.get("process.command"))
            return [Event(action="command.executed", source=source, **common,
                          detail={"command.line": line, "command.exit_code": attrs.get("process.exit_code")})]
        if attrs.get("gen_ai.operation.name") == "execute_tool" or "gen_ai.tool.name" in attrs:
            return [Event(action="tool.invoked", source=source, **common,
                          detail={"tool.name": str(attrs.get("gen_ai.tool.name", name)),
                                  "tool.arguments": str(attrs.get("gen_ai.tool.call.arguments", ""))})]
        if "file.path" in attrs:
            action = "file.modified" if attrs.get("file.operation") in ("write", "edit", "modify") else "file.read"
            return [Event(action=action, source=source, **common, detail={"file.path": str(attrs["file.path"])})]
        return []


class ShellLogAdapter(Adapter):
    """Normalize plain shell audit-log lines. Everything here is inferred."""

    harness = "shell"

    # The timestamp is anchored to an ISO-8601 shape on purpose: with a bare
    # \S+ any four-token line (a comment, a banner) would be turned into a
    # fabricated command.executed event with a garbage session id.
    LINE = re.compile(
        r"^(?P<ts>\d{4}-\d{2}-\d{2}T[0-9:.]+(?:Z|[+-]\d{2}:?\d{2})?)"
        r"\s+(?P<user>\S+)\s+(?P<session>\S+)\s+(?P<command>.+)$"
    )
    APPROVAL = re.compile(r"^approval (?P<decision>granted|denied)\b(?: for (?P<subject>.+))?$", re.IGNORECASE)

    def normalize(self, raw: str) -> List[Event]:
        match = self.LINE.match(raw.strip())
        if not match:
            return []
        command = match.group("command")
        common = dict(session_id=match.group("session"), harness=self.harness, fidelity="inferred",
                      timestamp=match.group("ts"), actor=match.group("user"))
        approval = self.APPROVAL.match(command)
        if approval:
            # A log line *saying* something was approved is evidence, not a report
            # from the runtime, so the event is deliberately marked inferred.
            action = "approval.allowed" if approval.group("decision").lower() == "granted" else "approval.denied"
            return [Event(action=action, source=self._source("log-line"), **common,
                          detail={"approval.subject": approval.group("subject") or "",
                                  "approval.decision": approval.group("decision").lower()})]
        return [Event(action="command.executed", source=self._source("log-line"), **common,
                      detail={"command.line": command})]


ADAPTERS: Dict[str, Adapter] = {
    "claude-code": ClaudeCodeHookAdapter(),
    "otel": OpenTelemetrySpanAdapter(),
    "shell": ShellLogAdapter(),
}


def adapter_for(name: str) -> Adapter:
    try:
        return ADAPTERS[name]
    except KeyError:
        raise KeyError(f"no adapter named {name!r}; known: {sorted(ADAPTERS)}") from None


def _compact(value: Any, limit: int = 200) -> str:
    """Arguments are recorded as a bounded string, never as unbounded blobs."""
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "..."
