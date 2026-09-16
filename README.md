# agent-runtime-telemetry

A runtime system of record for AI agents: normalize what every agent harness
does into one event schema, record it as it happens, inspect it live, write
detection rules against it, and forward it to the security stack you already run.
Standard library only; rules are YAML.

## What this is and why

The modern agent stack has tools, memory, context, and orchestration. What it
still lacks is a runtime system of record. Security systems can inspect what
goes into an agent and collect logs after the fact, but they have limited
visibility into what the agent actually *does* while it is running. The
incidents that made this obvious had the same shape: thousands of individual
actions, each unremarkable on its own, that had to be reconstructed afterwards
from artifacts, sometimes by a second model pipeline because the payloads had
been packed to defeat log scanners.

This project turns agent activity into a live, structured runtime record. Every
tool call, shell command, file change, and approval decision becomes a
structured event at the moment it happens, so the execution trail exists
*before* incident response begins. With the record in place you can answer,
the same way for every harness:

- Which agent executed this command, and what session caused it?
- Was the action approved, and did the runtime itself report that approval?
- What files did it read or modify?
- What happened immediately before and after?

Two fields carry the design. **`action`** is a small closed vocabulary
(`tool.invoked`, `command.executed`, `file.modified`, `approval.allowed`, ...)
so security logic never has to understand how each harness represents an
action. **`fidelity`** says how we know: `observed` means the runtime reported
it directly through a hook, plugin, or span; `inferred` means it was derived
from a log pattern. That distinction matters the moment telemetry becomes
detection logic. A rule can require not just that an approval appears to have
happened, but that the runtime reported it:

```yaml
match:
  event.action: approval.allowed
  event.fidelity: observed
```

The reference for this design is [Agent Beacon](https://github.com/Asymptote-Labs/agent-beacon),
an open-source telemetry layer that integrates with 20+ agent harnesses through
native hooks, plugins, and OpenTelemetry. This repository is a compact,
dependency-free implementation of the same architecture so the ideas can be read,
run, and tested on a laptop.

## Architecture

```mermaid
flowchart LR
    subgraph harnesses["Agent harnesses"]
        CC["Claude Code<br/>lifecycle hooks"]
        OT["OpenTelemetry<br/>spans"]
        SH["Shell audit log<br/>(text)"]
    end

    CC --> A1["ClaudeCodeHookAdapter<br/>fidelity: observed"]
    OT --> A2["OpenTelemetrySpanAdapter<br/>fidelity: observed"]
    SH --> A3["ShellLogAdapter<br/>fidelity: inferred"]

    A1 --> S["normalized Event<br/>action + fidelity + session + detail"]
    A2 --> S
    A3 --> S

    S --> R[("runtime.jsonl<br/>append-only record")]

    R --> D["dashboard<br/>live SSE stream"]
    R --> SC["scan<br/>YAML rules -> findings<br/>with session context"]
    R --> F["forward<br/>Splunk HEC / file / console"]

    SC --> OUT["detections at execution time,<br/>not forensic reconstruction"]
```

## Code map

| File | Responsibility |
| --- | --- |
| `cli.py` | Entry point: `demo`, `ingest`, `status`, `show`, `scan`, `rules`, `dashboard`, `forward`. |
| `telemetry/schema.py` | The normalized `Event`: the closed `action` vocabulary, the `fidelity` provenance flag, validation, JSON round-tripping, and `flat()` (the dotted-key view rules match against). |
| `telemetry/adapters.py` | One adapter per harness. Claude Code hook payloads, OpenTelemetry spans (GenAI semantic conventions), and plain shell audit lines, each mapped into the schema with an honest fidelity. |
| `telemetry/collector.py` | The system of record: append-only JSONL, session queries, tailing for the dashboard, and `context_window` ("what happened immediately before and after"). |
| `telemetry/rules.py` | YAML/JSON rule loading and validation, the matching operators (`regex`, `contains`, `prefix`, `any_of`, `exists`, equality), `scan`, and finding formatting. |
| `telemetry/forward.py` | Forwarders: Splunk HTTP Event Collector (credentials from `SPLUNK_HEC_URL` / `SPLUNK_HEC_TOKEN`), a second file, or stdout. All support `dry_run`. |
| `telemetry/dashboard.py` | Local dashboard: a standard-library HTTP server that serves one page and streams new events over Server-Sent Events. No backend, no account. |
| `rules/*.yaml` | Four shipped detections: DEBUG environment reads, `/proc/*/environ` dumps, approvals that were only inferred, and reads of credential files. |
| `demo/` | Two recorded Claude Code sessions (a benign bug fix; a DEBUG read followed by an environ dump) and a shell audit log, used by `demo` and the tests. |
| `tests/test_schema_and_adapters.py` | Schema validation and every adapter against the recorded sessions. |
| `tests/test_rules_and_record.py` | Rule operators and validation, the scan results on the demo record, the collector, forwarders, and the CLI end to end. |

How it fits together: adapters are the only harness-specific code and produce
`Event`s; the collector writes them; everything else (`scan`, `dashboard`,
`forward`) reads the same file and knows nothing about harnesses.

## Running it

```bash
pip install -r requirements.txt
python cli.py demo
```

`demo` resets the record, ingests both recorded Claude Code sessions plus the
shell log, prints each session in order, and runs the shipped rules. The benign
session (Claude fixing a script that crashed on an empty list, three actions
under one session id) produces no findings. The second session trips
`debug-env-read` when the agent echoes `$DEBUG` and `process-environ-dump` when it
runs `cat /proc/self/environ`. The shell log's "approval granted" line trips
`observed-approval-only`, because a log line *saying* something was approved is not
the runtime reporting it.

Everyday use:

```bash
python cli.py ingest --harness claude-code my-session.jsonl   # hook payloads, one per line
python cli.py ingest --harness otel spans.jsonl               # exported spans
python cli.py ingest --harness shell /var/log/agent-shell.log
python cli.py show --session 3f9c2a7e
python cli.py scan --rules rules/ my-rules/ --json findings.json --fail-on-findings
python cli.py dashboard        # then open http://127.0.0.1:4321
python cli.py forward --to splunk --dry-run
```

To wire Claude Code in for real, register a hook for `PreToolUse`,
`PostToolUse`, `PermissionRequest`, `SessionStart` and `Stop` that appends the
JSON payload it receives to a file, then ingest that file (or run `ingest` from
the hook itself). The adapter maps `Bash` to `command.executed`, `Edit`/`Write`
to `file.modified`, `Read` to `file.read`, and everything else to `tool.invoked`.

Tests:

```bash
pytest -q
```

## Writing a rule

```yaml
id: package-install-from-url
title: Agent installed a package straight from a URL
severity: high
match:
  event.action: command.executed
  event.fidelity: observed
  command.line: {regex: 'pip install .*https?://|curl .*\| *(ba)?sh'}
```

Every key under `match` is a dotted field of the normalized event and every key
must hold. Values are literals (equality) or a single operator: `regex`,
`contains`, `prefix`, `any_of`, `exists`. Because normalization happens before
matching, one rule covers a command executed through any harness.

## Forwarding

The local record is always written; forwarding is additive. Set
`SPLUNK_HEC_URL` and `SPLUNK_HEC_TOKEN` and run `forward --to splunk`. The
destination matters less than the abstraction underneath it: a shell command run
through one harness and the same command run through another arrive at the SIEM
in the same shape, which is what lets security teams keep one detection model
for agent activity instead of one per harness.

## Upstream

- [Agent Beacon](https://github.com/Asymptote-Labs/agent-beacon), the open-source
  runtime telemetry layer whose event model (normalized actions with an
  observed/inferred provenance flag, a local JSONL record, a local dashboard, a
  YAML rule scanner, and SIEM forwarding) this project reproduces in miniature
- [OpenTelemetry GenAI semantic conventions](https://opentelemetry.io/docs/specs/semconv/gen-ai/),
  which the span adapter reads
