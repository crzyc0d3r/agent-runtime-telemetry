"""A runtime system of record for AI agents: normalize, record, inspect, detect, forward."""

from .adapters import (
    ADAPTERS,
    Adapter,
    ClaudeCodeHookAdapter,
    OpenTelemetrySpanAdapter,
    ShellLogAdapter,
    adapter_for,
)
from .collector import Collector, context_window, find_event
from .forward import ConsoleForwarder, FileForwarder, ForwardResult, Forwarder, SplunkHECForwarder
from .rules import Finding, Rule, RuleError, format_findings, load_rules, parse_rule_text, scan, worst
from .schema import ACTIONS, FIDELITIES, Event, SchemaError, read_jsonl, summarize, validate

__all__ = [
    "ACTIONS",
    "ADAPTERS",
    "Adapter",
    "ClaudeCodeHookAdapter",
    "Collector",
    "ConsoleForwarder",
    "Event",
    "FIDELITIES",
    "FileForwarder",
    "Finding",
    "ForwardResult",
    "Forwarder",
    "OpenTelemetrySpanAdapter",
    "Rule",
    "RuleError",
    "SchemaError",
    "ShellLogAdapter",
    "SplunkHECForwarder",
    "adapter_for",
    "context_window",
    "find_event",
    "format_findings",
    "load_rules",
    "parse_rule_text",
    "read_jsonl",
    "scan",
    "summarize",
    "validate",
    "worst",
]
