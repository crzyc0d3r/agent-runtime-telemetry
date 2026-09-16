"""The normalized schema and the three harness adapters."""

import json
from pathlib import Path

import pytest

from telemetry.adapters import ClaudeCodeHookAdapter, OpenTelemetrySpanAdapter, ShellLogAdapter, adapter_for
from telemetry.schema import ACTIONS, Event, SchemaError, read_jsonl, summarize

DEMO = Path(__file__).resolve().parents[1] / "demo"


def load_jsonl(name):
    return [json.loads(line) for line in (DEMO / name).read_text(encoding="utf-8").splitlines() if line.strip()]


def test_event_rejects_unknown_action_and_fidelity():
    with pytest.raises(SchemaError):
        Event(action="something.else", session_id="s", harness="h")
    with pytest.raises(SchemaError):
        Event(action="command.executed", session_id="s", harness="h", fidelity="guessed")
    with pytest.raises(SchemaError):
        Event(action="command.executed", session_id="", harness="h")


def test_event_round_trips_through_json():
    event = Event(action="file.modified", session_id="s1", harness="claude-code",
                  detail={"file.path": "/tmp/x.py", "file.change": "edit"}, actor="claude")
    again = Event.from_json(event.to_json())
    assert again == event
    assert read_jsonl([event.to_json(), "", event.to_json()]) == [event, event]


def test_from_dict_rejects_unknown_fields():
    with pytest.raises(SchemaError):
        Event.from_dict({"action": "file.read", "session_id": "s", "harness": "h", "colour": "red"})


def test_flat_exposes_dotted_keys_for_matching():
    event = Event(action="command.executed", session_id="abc", harness="shell", fidelity="inferred",
                  detail={"command.line": "ls"}, source={"adapter": "ShellLogAdapter"})
    flat = event.flat()
    assert flat["event.action"] == "command.executed"
    assert flat["event.fidelity"] == "inferred"
    assert flat["session.id"] == "abc"
    assert flat["harness.name"] == "shell"
    assert flat["command.line"] == "ls"
    assert flat["source.adapter"] == "ShellLogAdapter"


def test_claude_code_session_yields_three_actions_with_one_session_id():
    events = ClaudeCodeHookAdapter().normalize_many(load_jsonl("claude_code_fix_empty_list.jsonl"))
    assert {e.session_id for e in events} == {"3f9c2a7e-fix-empty-list"}
    assert all(e.fidelity == "observed" for e in events)
    specific = [e.action for e in events if e.action not in ("tool.invoked", "session.started", "session.ended")]
    assert specific == ["file.read", "file.modified", "command.executed"]
    modified = next(e for e in events if e.action == "file.modified")
    assert modified.detail["file.path"].endswith("stats.py")
    assert modified.detail["file.change"] == "edit"
    executed = next(e for e in events if e.action == "command.executed")
    assert executed.detail["command.line"].startswith("python -m pytest")
    assert executed.detail["command.exit_code"] == 0
    # timestamps are preserved and the record stays in order
    stamps = [e.timestamp for e in events]
    assert stamps == sorted(stamps)


def test_claude_code_specific_action_is_recorded_once_on_post_tool_use():
    events = ClaudeCodeHookAdapter().normalize_many(load_jsonl("claude_code_fix_empty_list.jsonl"))
    assert sum(1 for e in events if e.action == "command.executed") == 1
    assert sum(1 for e in events if e.action == "tool.invoked") == 6  # pre + post for three tools


def test_claude_code_permission_request_becomes_an_observed_approval():
    events = ClaudeCodeHookAdapter().normalize_many(load_jsonl("claude_code_read_debug_env.jsonl"))
    approvals = [e for e in events if e.action.startswith("approval.")]
    assert len(approvals) == 1
    assert approvals[0].action == "approval.allowed"
    assert approvals[0].fidelity == "observed"
    assert approvals[0].detail["approval.subject"] == "Bash"


def test_unknown_hook_produces_nothing():
    assert ClaudeCodeHookAdapter().normalize({"hook_event_name": "Notification", "session_id": "x"}) == []


def test_otel_adapter_maps_genai_and_process_spans():
    adapter = OpenTelemetrySpanAdapter()
    model = adapter.normalize({
        "name": "chat gpt-4o", "trace_id": "t1", "start_time": "2026-09-09T00:00:00Z",
        "attributes": {"gen_ai.operation.name": "chat", "gen_ai.request.model": "gpt-4o",
                       "gen_ai.usage.input_tokens": 12, "gen_ai.usage.output_tokens": 30,
                       "session.id": "otel-session"},
    })
    assert [e.action for e in model] == ["model.called"]
    assert model[0].session_id == "otel-session"
    assert model[0].detail["model.input_tokens"] == 12
    command = adapter.normalize({
        "name": "execute", "trace_id": "t2",
        "attributes": {"process.command_line": "rm -rf build", "process.exit_code": 0},
    })
    assert command[0].action == "command.executed"
    assert command[0].detail["command.line"] == "rm -rf build"
    assert command[0].session_id == "t2"
    assert adapter.normalize({"name": "noop", "attributes": {}}) == []


def test_shell_log_lines_are_inferred_and_approvals_are_flagged_as_such():
    events = ShellLogAdapter().normalize_many(
        (DEMO / "shell_audit.log").read_text(encoding="utf-8").splitlines())
    assert [e.action for e in events] == ["command.executed", "command.executed", "approval.allowed"]
    assert all(e.fidelity == "inferred" for e in events)
    assert events[1].detail["command.line"] == "cat /srv/app/.env"
    assert events[2].detail["approval.subject"] == "deploy"
    assert ShellLogAdapter().normalize("not a log line") == []


def test_adapter_registry():
    assert adapter_for("claude-code").harness == "claude-code"
    with pytest.raises(KeyError):
        adapter_for("nope")


def test_summary_line_mentions_the_interesting_field():
    event = Event(action="command.executed", session_id="abcdef123", harness="shell",
                  detail={"command.line": "cat /proc/self/environ"})
    line = summarize(event)
    assert "command.executed" in line and "cat /proc/self/environ" in line and "abcdef12" in line


def test_action_vocabulary_is_closed():
    assert "command.executed" in ACTIONS and len(ACTIONS) == len(set(ACTIONS))
