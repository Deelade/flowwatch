"""Data models shared by the flowwatch modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class FlowError(Exception):
    """Raised when a conn.log cannot be read, parsed or understood."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    security_severity: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class Flow:
    """One normalized connection record from a Zeek conn.log."""

    index: int
    ts: float | None
    uid: str
    orig_h: str
    orig_port: int | None
    resp_h: str
    resp_port: int | None
    proto: str
    service: str
    duration: float | None
    orig_bytes: int | None
    resp_bytes: int | None
    conn_state: str
    history: str


@dataclass(frozen=True)
class ParsedLog:
    """A parsed conn.log with its column names and flows."""

    fields: tuple[str, ...]
    flows: tuple[Flow, ...]


@dataclass(frozen=True)
class Talker:
    """One source host ranked by total bytes."""

    host: str
    bytes: int
    flows: int

    def to_dict(self) -> dict[str, Any]:
        return {"host": self.host, "bytes": self.bytes, "flows": self.flows}


@dataclass(frozen=True)
class Summary:
    """Aggregate statistics for one conn.log."""

    flows: int
    orig_bytes: int
    resp_bytes: int
    unique_sources: int
    unique_destinations: int
    first_ts: float | None
    last_ts: float | None
    protocols: tuple[tuple[str, int], ...]
    services: tuple[tuple[str, int], ...]
    top_talkers: tuple[Talker, ...]
    top_destination_ports: tuple[tuple[int, int], ...]

    @property
    def total_bytes(self) -> int:
        return self.orig_bytes + self.resp_bytes

    @property
    def time_span_seconds(self) -> float | None:
        if self.first_ts is None or self.last_ts is None:
            return None
        return round(self.last_ts - self.first_ts, 3)

    def to_dict(self) -> dict[str, Any]:
        return {
            "flows": self.flows,
            "total_bytes": self.total_bytes,
            "orig_bytes": self.orig_bytes,
            "resp_bytes": self.resp_bytes,
            "unique_sources": self.unique_sources,
            "unique_destinations": self.unique_destinations,
            "time_span_seconds": self.time_span_seconds,
            "protocols": {name: count for name, count in self.protocols},
            "services": {name: count for name, count in self.services},
            "top_talkers": [talker.to_dict() for talker in self.top_talkers],
            "top_destination_ports": [
                {"port": port, "flows": count}
                for port, count in self.top_destination_ports
            ],
        }


@dataclass(frozen=True)
class Finding:
    """One rule hit on one connection log."""

    rule_id: str
    severity: str
    file: str
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]
    flow_indexes: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "flow_indexes": list(self.flow_indexes),
        }


@dataclass(frozen=True)
class AnalysisResult:
    """Result of analyzing one conn.log."""

    file: str
    fields: tuple[str, ...]
    summary: Summary
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def summary_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return counts
