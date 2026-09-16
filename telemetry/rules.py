"""Detection rules over the normalized record.

Rules are small YAML documents that match against the dotted fields of a
normalized event (see :meth:`telemetry.schema.Event.flat`). Because every
harness has already been mapped into the same schema, one rule covers all of
them: a shell command executed through one harness and the same command
executed through another look identical here.

A rule::

    id: debug-env-read
    title: Command references the DEBUG environment variable
    severity: medium
    match:
      event.action: command.executed
      command.line: {regex: '\\bDEBUG\\b'}

Every key under ``match`` must hold for the rule to fire (they are AND-ed). A
value is either a literal, compared for equality, or a single-operator mapping:

``{regex: PATTERN}``     regular-expression search on the field's string form
``{contains: TEXT}``     substring test
``{prefix: TEXT}``       starts-with test
``{any_of: [A, B]}``     equality against any listed value
``{exists: true}``       the field is present (or absent, with ``false``)

Provenance is a first-class predicate. Adding ``event.fidelity: observed``
means the rule only trusts actions the runtime itself reported, which is the
difference between "an approval appears to have happened" and "the runtime
reported that it did".
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from .collector import context_window
from .schema import Event

SEVERITIES = ("info", "low", "medium", "high", "critical")


class RuleError(ValueError):
    """Raised for a rule that cannot be loaded or evaluated."""


@dataclass
class Rule:
    id: str
    title: str
    match: Dict[str, Any]
    severity: str = "medium"
    description: str = ""
    tags: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.id or not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", self.id):
            raise RuleError(f"rule id must be lowercase kebab/dot case, got {self.id!r}")
        if self.severity not in SEVERITIES:
            raise RuleError(f"rule {self.id}: severity must be one of {SEVERITIES}")
        if not isinstance(self.match, dict) or not self.match:
            raise RuleError(f"rule {self.id}: 'match' must be a non-empty mapping")
        for key, condition in self.match.items():
            _compile_condition(self.id, key, condition)

    def matches(self, event: Event) -> bool:
        flat = event.flat()
        return all(_evaluate(key, condition, flat) for key, condition in self.match.items())

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Rule":
        allowed = {f for f in cls.__dataclass_fields__}
        unknown = set(data) - allowed
        if unknown:
            raise RuleError(f"rule {data.get('id', '?')}: unknown key(s) {sorted(unknown)}")
        try:
            return cls(**dict(data))
        except TypeError as exc:
            raise RuleError(f"rule {data.get('id', '?')}: {exc}") from exc


@dataclass
class Finding:
    """A rule that fired on an event, with the surrounding session context."""

    rule: Rule
    event: Event
    context: List[Event]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule": self.rule.id,
            "severity": self.rule.severity,
            "title": self.rule.title,
            "event": self.event.to_dict(),
            "context": [e.event_id for e in self.context],
        }


# -- condition evaluation --------------------------------------------------

OPERATORS = ("regex", "contains", "prefix", "any_of", "exists")


def _compile_condition(rule_id: str, key: str, condition: Any) -> None:
    if isinstance(condition, dict):
        if len(condition) != 1:
            raise RuleError(f"rule {rule_id}: condition for {key!r} must use exactly one operator")
        operator, operand = next(iter(condition.items()))
        if operator not in OPERATORS:
            raise RuleError(f"rule {rule_id}: unknown operator {operator!r} for {key!r}; "
                            f"expected one of {OPERATORS}")
        if operator == "regex":
            try:
                re.compile(str(operand))
            except re.error as exc:
                raise RuleError(f"rule {rule_id}: bad regex for {key!r}: {exc}") from exc
        if operator == "any_of" and not isinstance(operand, (list, tuple)):
            raise RuleError(f"rule {rule_id}: any_of for {key!r} needs a list")
        if operator == "exists" and not isinstance(operand, bool):
            raise RuleError(f"rule {rule_id}: exists for {key!r} needs true or false")


def _evaluate(key: str, condition: Any, flat: Mapping[str, Any]) -> bool:
    present = key in flat and flat[key] is not None
    value = flat.get(key)
    if isinstance(condition, dict):
        operator, operand = next(iter(condition.items()))
        if operator == "exists":
            return present == bool(operand)
        if not present:
            return False
        text = str(value)
        if operator == "regex":
            return re.search(str(operand), text) is not None
        if operator == "contains":
            return str(operand) in text
        if operator == "prefix":
            return text.startswith(str(operand))
        if operator == "any_of":
            return any(value == item or text == str(item) for item in operand)
        return False
    if not present:
        return False
    return value == condition or str(value) == str(condition)


# -- loading -------------------------------------------------------------------

def parse_rule_text(text: str, name: str = "<rule>") -> Rule:
    """Parse one rule from YAML (preferred) or JSON text."""
    data = _load_document(text, name)
    if not isinstance(data, dict):
        raise RuleError(f"{name}: a rule must be a mapping")
    return Rule.from_dict(data)


def load_rules(paths: Iterable[Path]) -> List[Rule]:
    rules: List[Rule] = []
    for path in paths:
        path = Path(path)
        if path.is_dir():
            files = sorted(p for p in path.iterdir() if p.suffix in (".yaml", ".yml", ".json"))
            rules.extend(load_rules(files))
            continue
        rules.append(parse_rule_text(path.read_text(encoding="utf-8"), path.name))
    ids = [r.id for r in rules]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise RuleError(f"duplicate rule id(s): {duplicates}")
    return rules


def _load_document(text: str, name: str) -> Any:
    try:
        import yaml  # type: ignore
    except ImportError:  # pragma: no cover - exercised only without PyYAML
        yaml = None
    if yaml is not None:
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise RuleError(f"{name}: invalid YAML: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuleError(f"{name}: PyYAML is not installed and the file is not JSON: {exc}") from exc


# -- scanning ------------------------------------------------------------------

def scan(events: Sequence[Event], rules: Sequence[Rule], before: int = 2, after: int = 2) -> List[Finding]:
    """Evaluate every rule against every event, in record order."""
    findings: List[Finding] = []
    for index, event in enumerate(events):
        for rule in rules:
            if rule.matches(event):
                findings.append(Finding(rule=rule, event=event,
                                        context=context_window(events, index, before, after)))
    return findings


def format_findings(findings: Sequence[Finding]) -> str:
    if not findings:
        return "no findings"
    lines: List[str] = []
    for finding in findings:
        event = finding.event
        lines.append(f"[{finding.rule.severity.upper():<8}] {finding.rule.id}: {finding.rule.title}")
        lines.append(f"           at {event.timestamp}  session {event.session_id}  harness {event.harness}")
        lines.append(f"           {event.action} ({event.fidelity})  {_what(event)}")
        if finding.context:
            lines.append("           context:")
            for ctx in finding.context:
                marker = "->" if ctx.event_id == event.event_id else "  "
                lines.append(f"             {marker} {ctx.action:<18} {_what(ctx)}")
    return "\n".join(lines)


def _what(event: Event) -> str:
    for key in ("command.line", "file.path", "tool.name", "model.name", "approval.subject", "network.url"):
        if key in event.detail and event.detail[key]:
            return str(event.detail[key])[:80]
    return ""


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity) if severity in SEVERITIES else -1


def worst(findings: Sequence[Finding]) -> Optional[Finding]:
    return max(findings, key=lambda f: severity_rank(f.rule.severity)) if findings else None
