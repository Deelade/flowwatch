"""Log loading, summary statistics and rule evaluation."""

from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path

from .models import AnalysisResult, ParsedLog, Summary, Talker
from .parser import load_conn_log, parse_conn_log
from .rules import evaluate_flows


def summarize(flows) -> Summary:
    """Compute aggregate statistics for a sequence of flows."""
    flow_list = tuple(flows)
    orig_bytes = sum(flow.orig_bytes or 0 for flow in flow_list)
    resp_bytes = sum(flow.resp_bytes or 0 for flow in flow_list)
    sources = {flow.orig_h for flow in flow_list if flow.orig_h}
    destinations = {flow.resp_h for flow in flow_list if flow.resp_h}
    timestamps = [flow.ts for flow in flow_list if flow.ts is not None]

    protocol_counts: Counter[str] = Counter()
    service_counts: Counter[str] = Counter()
    talker_bytes: dict[str, int] = defaultdict(int)
    talker_flows: Counter[str] = Counter()
    port_counts: Counter[int] = Counter()

    for flow in flow_list:
        protocol_counts[flow.proto or "unknown"] += 1
        for part in flow.service.split(","):
            name = part.strip().lower()
            if name and name != "-":
                service_counts[name] += 1
        if flow.orig_h:
            talker_bytes[flow.orig_h] += (flow.orig_bytes or 0) + (
                flow.resp_bytes or 0
            )
            talker_flows[flow.orig_h] += 1
        if flow.resp_port is not None:
            port_counts[flow.resp_port] += 1

    top_talkers = tuple(
        Talker(host=host, bytes=total, flows=talker_flows[host])
        for host, total in sorted(
            talker_bytes.items(), key=lambda item: (-item[1], item[0])
        )[:5]
    )
    top_ports = tuple(
        sorted(port_counts.items(), key=lambda item: (-item[1], item[0]))[:5]
    )
    protocols = tuple(
        sorted(protocol_counts.items(), key=lambda item: (-item[1], item[0]))
    )
    services = tuple(
        sorted(service_counts.items(), key=lambda item: (-item[1], item[0]))
    )

    return Summary(
        flows=len(flow_list),
        orig_bytes=orig_bytes,
        resp_bytes=resp_bytes,
        unique_sources=len(sources),
        unique_destinations=len(destinations),
        first_ts=min(timestamps) if timestamps else None,
        last_ts=max(timestamps) if timestamps else None,
        protocols=protocols,
        services=services,
        top_talkers=top_talkers,
        top_destination_ports=top_ports,
    )


def analyze_text(text: str, label: str = "conn.log") -> AnalysisResult:
    """Parse conn.log text, summarize it and run every rule."""
    parsed: ParsedLog = parse_conn_log(text, label)
    return AnalysisResult(
        file=label,
        fields=parsed.fields,
        summary=summarize(parsed.flows),
        findings=evaluate_flows(parsed.flows, label),
    )


def analyze_path(path: str | Path) -> AnalysisResult:
    """Load one conn.log file from disk and analyze it."""
    log_path = Path(path)
    parsed = load_conn_log(log_path)
    label = log_path.as_posix()
    return AnalysisResult(
        file=label,
        fields=parsed.fields,
        summary=summarize(parsed.flows),
        findings=evaluate_flows(parsed.flows, label),
    )
