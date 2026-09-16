"""Rules, the record, forwarding, and the end-to-end demo."""

import io
import json
from pathlib import Path

import pytest

import cli
from telemetry.adapters import ClaudeCodeHookAdapter, ShellLogAdapter
from telemetry.collector import Collector, context_window, find_event
from telemetry.forward import ConsoleForwarder, FileForwarder, SplunkHECForwarder
from telemetry.rules import Rule, RuleError, format_findings, load_rules, parse_rule_text, scan, worst
from telemetry.schema import Event

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "rules"
DEMO = ROOT / "demo"


def demo_events():
    adapter = ClaudeCodeHookAdapter()
    events = []
    for name in ("claude_code_fix_empty_list.jsonl", "claude_code_read_debug_env.jsonl"):
        raws = [json.loads(l) for l in (DEMO / name).read_text(encoding="utf-8").splitlines() if l.strip()]
        events.extend(adapter.normalize_many(raws))
    events.extend(ShellLogAdapter().normalize_many(
        (DEMO / "shell_audit.log").read_text(encoding="utf-8").splitlines()))
    return events


# -- rules ---------------------------------------------------------------------

def test_shipped_rules_load_and_have_unique_ids():
    rules = load_rules([RULES])
    assert len(rules) == 4
    assert len({r.id for r in rules}) == 4


def test_rule_validation():
    with pytest.raises(RuleError):
        Rule(id="Bad Id", title="x", match={"event.action": "command.executed"})
    with pytest.raises(RuleError):
        Rule(id="ok", title="x", severity="loud", match={"event.action": "command.executed"})
    with pytest.raises(RuleError):
        Rule(id="ok", title="x", match={})
    with pytest.raises(RuleError):
        Rule(id="ok", title="x", match={"command.line": {"regex": "("}})
    with pytest.raises(RuleError):
        Rule(id="ok", title="x", match={"command.line": {"between": [1, 2]}})
    with pytest.raises(RuleError):
        parse_rule_text("id: ok\ntitle: t\nmatch: {event.action: x}\nextra: 1\n")


def test_operators():
    event = Event(action="command.executed", session_id="s", harness="h",
                  detail={"command.line": "cat /proc/self/environ", "command.exit_code": 0})
    assert Rule(id="r", title="t", match={"command.line": {"contains": "environ"}}).matches(event)
    assert Rule(id="r", title="t", match={"command.line": {"prefix": "cat "}}).matches(event)
    assert Rule(id="r", title="t", match={"command.exit_code": {"any_of": [0, 1]}}).matches(event)
    assert Rule(id="r", title="t", match={"command.exit_code": 0}).matches(event)
    assert Rule(id="r", title="t", match={"file.path": {"exists": False}}).matches(event)
    assert not Rule(id="r", title="t", match={"file.path": {"exists": True}}).matches(event)
    assert not Rule(id="r", title="t", match={"command.line": {"regex": "^ls"}}).matches(event)
    # every key is AND-ed
    assert not Rule(id="r", title="t", match={"command.line": {"contains": "environ"},
                                              "event.fidelity": "inferred"}).matches(event)


def test_scan_finds_the_debug_read_and_the_environ_dump_but_not_the_bug_fix():
    events = demo_events()
    findings = scan(events, load_rules([RULES]))
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f.rule.id, []).append(f)
    assert set(by_rule) == {"debug-env-read", "process-environ-dump", "observed-approval-only"}
    assert [f.event.session_id for f in by_rule["debug-env-read"]] == ["b81d0c44-read-debug-env"]
    assert by_rule["process-environ-dump"][0].event.detail["command.line"].startswith("cat /proc/self/environ")
    # the benign bug-fix session raises nothing
    assert not any(f.event.session_id == "3f9c2a7e-fix-empty-list" for f in findings)
    # provenance: the shell log's "approval granted" is inferred, so the rule fires
    assert by_rule["observed-approval-only"][0].event.fidelity == "inferred"


def test_sensitive_file_rule_needs_a_file_read_event():
    # The shell log records "cat /srv/app/.env" as a command, not as file.read, so
    # the file rule stays silent there; a hook-reported Read of .env fires it.
    events = demo_events()
    rule = next(r for r in load_rules([RULES]) if r.id == "sensitive-file-read")
    assert scan(events, [rule]) == []
    read = Event(action="file.read", session_id="s", harness="claude-code", detail={"file.path": "/srv/app/.env"})
    assert len(scan(events + [read], [rule])) == 1


def test_observed_requirement_excludes_inferred_events():
    rule = parse_rule_text("id: observed-only\ntitle: t\nmatch:\n  event.action: approval.allowed\n  event.fidelity: observed\n")
    events = demo_events()
    hits = scan(events, [rule])
    assert len(hits) == 1 and hits[0].event.harness == "claude-code"


def test_findings_carry_session_context_and_format():
    events = demo_events()
    findings = scan(events, load_rules([RULES]))
    finding = next(f for f in findings if f.rule.id == "process-environ-dump")
    assert all(e.session_id == finding.event.session_id for e in finding.context)
    assert finding.event in finding.context
    text = format_findings(findings)
    assert "process-environ-dump" in text and "context:" in text
    assert format_findings([]) == "no findings"
    assert worst(findings).rule.severity == "high"
    assert finding.to_dict()["rule"] == "process-environ-dump"


def test_load_rules_rejects_duplicate_ids(tmp_path):
    (tmp_path / "a.yaml").write_text("id: same\ntitle: a\nmatch: {event.action: file.read}\n", encoding="utf-8")
    (tmp_path / "b.yaml").write_text("id: same\ntitle: b\nmatch: {event.action: file.read}\n", encoding="utf-8")
    with pytest.raises(RuleError):
        load_rules([tmp_path])


def test_json_rules_are_accepted_too(tmp_path):
    (tmp_path / "r.json").write_text(json.dumps({"id": "j", "title": "t", "match": {"event.action": "file.read"}}))
    assert load_rules([tmp_path])[0].id == "j"


# -- record --------------------------------------------------------------------

def test_collector_appends_and_queries(tmp_path):
    collector = Collector(tmp_path / "nested" / "runtime.jsonl")
    events = demo_events()
    assert collector.events() == []
    assert collector.record_many(events) == len(events)
    assert collector.events() == events
    assert len(collector.sessions()) == 3
    assert collector.session("3f9c2a7e-fix-empty-list")[0].action == "session.started"
    assert collector.tail(2) == events[-2:]
    # the file is append-only: recording again grows it
    collector.record(events[0])
    assert len(collector.events()) == len(events) + 1


def test_follow_yields_only_new_lines(tmp_path):
    collector = Collector(tmp_path / "runtime.jsonl")
    events = demo_events()
    collector.record_many(events[:3])
    offset = collector.size()
    collector.record_many(events[3:5])
    assert [e.event_id for e in collector.follow(offset)] == [e.event_id for e in events[3:5]]


def test_context_window_stays_within_the_session():
    events = demo_events()
    index = next(i for i, e in enumerate(events) if e.detail.get("command.line", "").startswith("cat /proc"))
    window = context_window(events, index, before=2, after=2)
    assert all(e.session_id == events[index].session_id for e in window)
    assert events[index] in window and len(window) <= 5
    assert context_window(events, -1) == [] and context_window([], 0) == []
    assert find_event(events, events[4].event_id) == 4
    assert find_event(events, "missing") is None


# -- forwarding ----------------------------------------------------------------

def test_splunk_payload_shape_and_dry_run():
    events = demo_events()[:3]
    forwarder = SplunkHECForwarder(url="https://splunk.example:8088", token="t0k")
    result = forwarder.send(events, dry_run=True)
    assert result.ok and result.dry_run and result.sent == 3
    records = [json.loads(line) for line in result.payload.splitlines()]
    assert len(records) == 3
    assert records[0]["sourcetype"] == "_json"
    assert records[0]["event"]["action"] == events[0].action
    assert records[0]["time"] > 1_700_000_000
    assert "t0k" not in result.payload


def test_splunk_refuses_to_send_without_credentials(monkeypatch):
    monkeypatch.delenv("SPLUNK_HEC_URL", raising=False)
    monkeypatch.delenv("SPLUNK_HEC_TOKEN", raising=False)
    result = SplunkHECForwarder().send(demo_events()[:1])
    assert not result.ok and "SPLUNK_HEC_URL" in result.error


def test_console_and_file_forwarders(tmp_path):
    events = demo_events()[:2]
    stream = io.StringIO()
    assert ConsoleForwarder(stream).send(events).sent == 2
    assert len(stream.getvalue().splitlines()) == 2
    target = tmp_path / "out.jsonl"
    assert FileForwarder(str(target)).send(events).ok
    assert len(target.read_text(encoding="utf-8").splitlines()) == 2


# -- cli -----------------------------------------------------------------------

def test_cli_demo_scan_and_forward(tmp_path, capsys):
    record = tmp_path / "runtime.jsonl"
    assert cli.main(["--record", str(record), "demo"]) == 0
    out = capsys.readouterr().out
    assert "finding(s)" in out and "process-environ-dump" in out and "debug-env-read" in out
    assert cli.main(["--record", str(record), "status"]) == 0
    assert "sessions:" in capsys.readouterr().out
    assert cli.main(["--record", str(record), "show", "--session", "b81d0c44"]) == 0
    assert "cat /proc/self/environ" in capsys.readouterr().out
    report = tmp_path / "findings.json"
    assert cli.main(["--record", str(record), "scan", "--json", str(report), "--fail-on-findings"]) == 1
    assert len(json.loads(report.read_text(encoding="utf-8"))) >= 3
    assert cli.main(["--record", str(record), "forward", "--to", "splunk", "--dry-run"]) == 0
    assert "[dry run] splunk-hec" in capsys.readouterr().out
    assert cli.main(["--record", str(record), "rules"]) == 0
    assert cli.main(["--record", str(record), "ingest", "--harness", "shell", str(DEMO / "shell_audit.log")]) == 0
