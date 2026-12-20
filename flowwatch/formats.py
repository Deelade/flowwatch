"""Report renderers: text and JSON."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import SEVERITIES, AnalysisResult, Rule, Summary
from .rules import RULES

FORMATS = ("text", "json")


def human_bytes(value: int | None) -> str:
    """Format a byte count with decimal units (1 KB = 1,000 bytes)."""
    if value is None:
        return "n/a"
    amount = float(value)
    units = ("B", "KB", "MB", "GB", "TB")
    index = 0
    while abs(amount) >= 1000 and index < len(units) - 1:
        amount /= 1000.0
        index += 1
    if index == 0:
        return f"{int(amount)} B"
    return f"{amount:.1f} {units[index]}"


def _flow_count(count: int) -> str:
    return f"{count} flow" if count == 1 else f"{count} flows"


def _finding_count(count: int) -> str:
    return f"{count} finding" if count == 1 else f"{count} findings"


def _flow_refs(indexes: tuple[int, ...]) -> str:
    if not indexes:
        return ""
    if len(indexes) == 1:
        return f" (flow {indexes[0]})"
    if len(indexes) <= 8:
        joined = ", ".join(str(index) for index in indexes)
        return f" (flows {joined})"
    head = ", ".join(str(index) for index in indexes[:6])
    return f" (flows {head}, ... {len(indexes)} total)"


def _evidence_text(evidence: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, value in evidence.items():
        if isinstance(value, str):
            parts.append(f"{key}={value}")
        else:
            parts.append(f"{key}={json.dumps(value)}")
    return "; ".join(parts)


def _summary_lines(summary: Summary) -> list[str]:
    span = summary.time_span_seconds
    span_text = "n/a" if span is None else f"{span:g} s"
    protocols = ", ".join(f"{name} {count}" for name, count in summary.protocols)
    services = ", ".join(f"{name} {count}" for name, count in summary.services)
    talkers = ", ".join(
        f"{talker.host} ({human_bytes(talker.bytes)}, {_flow_count(talker.flows)})"
        for talker in summary.top_talkers
    )
    ports = ", ".join(
        f"{port} ({count})" for port, count in summary.top_destination_ports
    )
    return [
        "Summary",
        f"  Sources: {summary.unique_sources} | Destinations: "
        f"{summary.unique_destinations} | Time span: {span_text}",
        f"  Bytes: {human_bytes(summary.total_bytes)} total "
        f"(sent {human_bytes(summary.orig_bytes)}, "
        f"received {human_bytes(summary.resp_bytes)})",
        f"  Protocols: {protocols or 'none'}",
        f"  Services: {services or 'none'}",
        f"  Top talkers: {talkers or 'none'}",
        f"  Top destination ports: {ports or 'none'}",
    ]


def format_text(result: AnalysisResult) -> str:
    """Human readable report with a summary and one block per finding."""
    summary = result.summary
    counts = result.summary_counts()
    lines = [
        f"flowwatch {__version__}: analyzed {result.file}, "
        f"{_flow_count(summary.flows)}, {human_bytes(summary.total_bytes)}, "
        f"{_finding_count(counts['total'])} "
        f"(critical {counts['critical']}, high {counts['high']}, "
        f"medium {counts['medium']}, low {counts['low']})",
        "",
        *_summary_lines(summary),
    ]
    if not result.findings:
        lines.append("")
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    for finding in result.findings:
        lines.append("")
        lines.append(
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.title} - "
            f"{finding.file}{_flow_refs(finding.flow_indexes)}"
        )
        lines.append(f"  {finding.detail}")
        lines.append(f"  Evidence: {_evidence_text(finding.evidence)}")
        lines.append(f"  Fix: {finding.remediation}")
    return "\n".join(lines) + "\n"


def build_report(result: AnalysisResult) -> dict[str, Any]:
    """Build the JSON report structure."""
    counts = result.summary_counts()
    summary = result.summary.to_dict()
    summary["findings"] = {
        "total": counts["total"],
        **{severity: counts[severity] for severity in SEVERITIES},
    }
    return {
        "tool": "flowwatch",
        "version": __version__,
        "file": result.file,
        "fields": list(result.fields),
        "summary": summary,
        "findings": [finding.to_dict() for finding in result.findings],
    }


def format_json(result: AnalysisResult) -> str:
    return json.dumps(build_report(result), indent=2) + "\n"


def render(result: AnalysisResult, fmt: str) -> str:
    """Render an analysis result in the requested format."""
    if fmt == "text":
        return format_text(result)
    if fmt == "json":
        return format_json(result)
    raise ValueError(f"unknown format: {fmt}")


def format_rules_text(rules: tuple[Rule, ...] = RULES) -> str:
    """Plain text listing of every rule with its fix."""
    lines: list[str] = []
    for rule in rules:
        lines.append(f"{rule.id}  {rule.severity:<8}  {rule.title}")
        lines.append(f"    {rule.description}")
        lines.append(f"    Fix: {rule.remediation}")
    return "\n".join(lines) + "\n"
