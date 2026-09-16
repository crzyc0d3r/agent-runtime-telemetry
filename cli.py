"""Command line for the runtime record.

    python cli.py demo                              # ingest the recorded sessions, then scan
    python cli.py ingest --harness claude-code demo/claude_code_fix_empty_list.jsonl
    python cli.py ingest --harness shell demo/shell_audit.log
    python cli.py status                            # record location, sessions, counts
    python cli.py show --session 3f9c2a7e           # one session, in order
    python cli.py scan                              # evaluate rules/ against the record
    python cli.py scan --rules my-rules/            # your own rule directory
    python cli.py dashboard                         # http://127.0.0.1:4321
    python cli.py forward --to splunk --dry-run     # see the exact payload
    python cli.py rules                             # list the loaded rules

The record lives at ~/.agent-telemetry/runtime.jsonl unless AGENT_TELEMETRY_PATH
or --record says otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from telemetry.adapters import adapter_for
from telemetry.collector import DEFAULT_PATH, Collector
from telemetry.dashboard import render_text, serve, session_counts
from telemetry.forward import ConsoleForwarder, FileForwarder, SplunkHECForwarder
from telemetry.rules import format_findings, load_rules, scan

HERE = Path(__file__).resolve().parent
RULES_DIR = HERE / "rules"
DEMO_DIR = HERE / "demo"


def read_raw(path: Path, harness: str) -> List[object]:
    text = path.read_text(encoding="utf-8")
    if harness == "shell":
        return [line for line in text.splitlines() if line.strip()]
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def cmd_ingest(args: argparse.Namespace, collector: Collector) -> int:
    adapter = adapter_for(args.harness)
    total = 0
    for name in args.files:
        raws = read_raw(Path(name), args.harness)
        events = adapter.normalize_many(raws)
        collector.record_many(events)
        total += len(events)
        print(f"{name}: {len(raws)} raw records -> {len(events)} normalized events")
    print(f"recorded {total} events to {collector.path}")
    return 0


def cmd_status(args: argparse.Namespace, collector: Collector) -> int:
    events = collector.events()
    print(f"record: {collector.path}")
    print(f"events: {len(events)}")
    counts = session_counts(events)
    if counts:
        print("sessions:")
        for session_id, count in counts.items():
            harnesses = sorted({e.harness for e in events if e.session_id == session_id})
            print(f"  {session_id:<32} {count:>4} events  {', '.join(harnesses)}")
    return 0


def cmd_show(args: argparse.Namespace, collector: Collector) -> int:
    events = collector.events()
    if args.session:
        events = [e for e in events if e.session_id.startswith(args.session)]
    if args.tail:
        events = events[-args.tail:]
    print(render_text(events))
    return 0


def cmd_scan(args: argparse.Namespace, collector: Collector) -> int:
    rules = load_rules([Path(p) for p in (args.rules or [RULES_DIR])])
    events = collector.events()
    findings = scan(events, rules)
    print(f"{len(rules)} rules against {len(events)} events: {len(findings)} finding(s)")
    print()
    print(format_findings(findings))
    if args.json:
        Path(args.json).write_text(json.dumps([f.to_dict() for f in findings], indent=2), encoding="utf-8")
        print(f"\nwrote {args.json}")
    return 1 if findings and args.fail_on_findings else 0


def cmd_rules(args: argparse.Namespace, collector: Collector) -> int:
    rules = load_rules([Path(p) for p in (args.rules or [RULES_DIR])])
    for rule in rules:
        print(f"{rule.severity:<8} {rule.id:<28} {rule.title}")
        for key, condition in rule.match.items():
            print(f"         {key} = {condition}")
    return 0


def cmd_dashboard(args: argparse.Namespace, collector: Collector) -> int:
    serve(collector, host=args.host, port=args.port, block=True)
    return 0


def cmd_forward(args: argparse.Namespace, collector: Collector) -> int:
    events = collector.events()
    if args.session:
        events = [e for e in events if e.session_id.startswith(args.session)]
    if args.to == "splunk":
        forwarder = SplunkHECForwarder()
    elif args.to == "file":
        if not args.path:
            print("error: --path is required with --to file", file=sys.stderr)
            return 2
        forwarder = FileForwarder(args.path)
    else:
        forwarder = ConsoleForwarder()
    result = forwarder.send(events, dry_run=args.dry_run)
    if result.dry_run:
        print(f"[dry run] {result.destination}: would send {result.sent} events")
        if result.payload:
            print(result.payload[:2000] + ("\n..." if len(result.payload) > 2000 else ""))
        return 0
    if not result.ok:
        print(f"{result.destination}: failed: {result.error}", file=sys.stderr)
        return 1
    print(f"{result.destination}: sent {result.sent} events")
    return 0


def cmd_demo(args: argparse.Namespace, collector: Collector) -> int:
    """The two recorded sessions, then the scan, in one go."""
    if collector.path.exists() and not args.keep:
        collector.path.unlink()
    plan = [
        ("claude-code", DEMO_DIR / "claude_code_fix_empty_list.jsonl"),
        ("claude-code", DEMO_DIR / "claude_code_read_debug_env.jsonl"),
        ("shell", DEMO_DIR / "shell_audit.log"),
    ]
    for harness, path in plan:
        events = adapter_for(harness).normalize_many(read_raw(path, harness))
        collector.record_many(events)
        print(f"{path.name:<40} {len(events):>2} events")
    print()
    print("session 3f9c2a7e: fixing a script that crashed on an empty list")
    print(render_text(collector.session("3f9c2a7e-fix-empty-list")))
    print()
    print("session b81d0c44: reading the DEBUG environment variable")
    print(render_text(collector.session("b81d0c44-read-debug-env")))
    print()
    rules = load_rules([RULES_DIR])
    findings = scan(collector.events(), rules)
    print(f"scan: {len(rules)} rules, {len(findings)} finding(s)")
    print()
    print(format_findings(findings))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--record", default=str(DEFAULT_PATH), help="path of the JSONL record")
    sub = parser.add_subparsers(dest="command")

    ingest = sub.add_parser("ingest", help="normalize raw harness telemetry into the record")
    ingest.add_argument("--harness", required=True, choices=("claude-code", "otel", "shell"))
    ingest.add_argument("files", nargs="+")

    sub.add_parser("status", help="where the record is and what it holds")

    show = sub.add_parser("show", help="print events")
    show.add_argument("--session", help="session id or prefix")
    show.add_argument("--tail", type=int, default=0)

    scan_cmd = sub.add_parser("scan", help="evaluate detection rules against the record")
    scan_cmd.add_argument("--rules", nargs="*", help="rule files or directories (default: rules/)")
    scan_cmd.add_argument("--json", help="also write findings to this file")
    scan_cmd.add_argument("--fail-on-findings", action="store_true")

    rules_cmd = sub.add_parser("rules", help="list the loaded rules")
    rules_cmd.add_argument("--rules", nargs="*")

    dash = sub.add_parser("dashboard", help="serve the live dashboard")
    dash.add_argument("--host", default="127.0.0.1")
    dash.add_argument("--port", type=int, default=4321)

    fwd = sub.add_parser("forward", help="send the record downstream")
    fwd.add_argument("--to", choices=("splunk", "file", "console"), default="console")
    fwd.add_argument("--path", help="destination file for --to file")
    fwd.add_argument("--session")
    fwd.add_argument("--dry-run", action="store_true")

    demo = sub.add_parser("demo", help="ingest the recorded sessions and scan them")
    demo.add_argument("--keep", action="store_true", help="append to an existing record instead of resetting it")

    args = parser.parse_args(argv)
    collector = Collector(Path(args.record))
    commands = {
        "ingest": cmd_ingest, "status": cmd_status, "show": cmd_show, "scan": cmd_scan,
        "rules": cmd_rules, "dashboard": cmd_dashboard, "forward": cmd_forward, "demo": cmd_demo,
    }
    if args.command is None:
        parser.print_help()
        return 0
    return commands[args.command](args, collector)


if __name__ == "__main__":
    raise SystemExit(main())
