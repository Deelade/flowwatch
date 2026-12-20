"""Detection rules for flowwatch.

Every threshold is a module constant so tests and the README can point
at one number. All detection is deterministic and offline.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from .models import Finding, Flow, Rule, SEVERITY_RANK

# Thresholds (documented in the README).
PORT_SCAN_MIN_PORTS = 15
HOST_SWEEP_MIN_HOSTS = 15
BEACON_MIN_CONNECTIONS = 8
BEACON_MAX_SPREAD = 0.25
LARGE_TRANSFER_BYTES = 10_000_000
EXFIL_MIN_BYTES = 1_000_000
EXFIL_RATIO = 10
LONG_CONNECTION_SECONDS = 3600
REJECTED_FLOOD_MIN = 20
MANY_DESTINATIONS_MIN = 20
ICMP_SWEEP_MIN_HOSTS = 10
CONCENTRATION_MIN_FLOWS = 50
CONCENTRATION_SHARE = 0.8

CLEARTEXT_SERVICES = ("http", "telnet", "ftp", "pop3", "imap")
RISKY_PORTS = {
    21: "ftp",
    23: "telnet",
    445: "smb",
    1433: "mssql",
    1521: "oracle",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    9200: "elasticsearch",
    27017: "mongodb",
}

RULES: tuple[Rule, ...] = (
    Rule(
        id="FLW-001",
        title="Possible port scan",
        severity="high",
        description=(
            f"A single source contacted {PORT_SCAN_MIN_PORTS} or more distinct "
            "destination ports."
        ),
        remediation=(
            "Confirm the source is an authorized scanner. Block the source or "
            "restrict access to the contacted services if it is not."
        ),
        security_severity="8.0",
        tags=("network", "scan", "discovery"),
    ),
    Rule(
        id="FLW-002",
        title="Possible host sweep",
        severity="medium",
        description=(
            f"A single source made unanswered connection attempts (S0 or REJ) "
            f"to {HOST_SWEEP_MIN_HOSTS} or more distinct destination hosts."
        ),
        remediation=(
            "Check whether the source is an authorized discovery tool. Investigate "
            "the host if the sweep was not approved."
        ),
        security_severity="5.5",
        tags=("network", "scan", "discovery"),
    ),
    Rule(
        id="FLW-003",
        title="Possible beaconing",
        severity="high",
        description=(
            f"A source made {BEACON_MIN_CONNECTIONS} or more connections to the "
            f"same destination host and port with a duration spread of "
            f"{BEACON_MAX_SPREAD} or less."
        ),
        remediation=(
            "Inspect the destination and the process on the source host. Add the "
            "indicator to the block list if it is not approved software."
        ),
        security_severity="7.5",
        tags=("network", "command-and-control", "beacon"),
    ),
    Rule(
        id="FLW-004",
        title="Large outbound transfer",
        severity="high",
        description=(
            f"A single source sent {LARGE_TRANSFER_BYTES:,} bytes or more."
        ),
        remediation=(
            "Confirm the transfer was expected. Check the destination and the "
            "files or data involved."
        ),
        security_severity="7.0",
        tags=("network", "exfiltration"),
    ),
    Rule(
        id="FLW-005",
        title="Possible data exfiltration",
        severity="critical",
        description=(
            f"A single source sent at least {EXFIL_MIN_BYTES:,} bytes and at "
            f"least {EXFIL_RATIO} times more data than it received."
        ),
        remediation=(
            "Treat the host as suspicious. Identify the data, block the "
            "destination and start the incident process."
        ),
        security_severity="9.0",
        tags=("network", "exfiltration"),
    ),
    Rule(
        id="FLW-006",
        title="Long-lived connection",
        severity="medium",
        description=(
            f"A single connection lasted more than {LONG_CONNECTION_SECONDS} "
            "seconds."
        ),
        remediation=(
            "Check the service and the session content. Long sessions can be "
            "remote access or command-and-control."
        ),
        security_severity="5.0",
        tags=("network", "command-and-control"),
    ),
    Rule(
        id="FLW-007",
        title="Cleartext protocol observed",
        severity="medium",
        description=(
            "A flow used a cleartext service: http, telnet, ftp, pop3 or imap."
        ),
        remediation=(
            "Replace the cleartext protocol with an encrypted one and block the "
            "legacy port or service."
        ),
        security_severity="4.5",
        tags=("network", "cleartext"),
    ),
    Rule(
        id="FLW-008",
        title="Rejected-connection flood",
        severity="medium",
        description=(
            f"A single source had {REJECTED_FLOOD_MIN} or more flows with "
            "conn_state REJ."
        ),
        remediation=(
            "Check whether the source is scanning or misconfigured. Rate-limit or "
            "block the source."
        ),
        security_severity="5.0",
        tags=("network", "denial-of-service", "scan"),
    ),
    Rule(
        id="FLW-009",
        title="Many destinations from one source",
        severity="low",
        description=(
            f"A single source contacted {MANY_DESTINATIONS_MIN} or more distinct "
            "destination hosts."
        ),
        remediation=(
            "Review what the source is doing. Spread-out connections can be "
            "benign or can be discovery activity."
        ),
        security_severity="3.0",
        tags=("network", "discovery"),
    ),
    Rule(
        id="FLW-010",
        title="Sensitive service port contacted",
        severity="high",
        description=(
            "A flow used a sensitive service port: ftp 21, telnet 23, smb 445, "
            "mssql 1433, oracle 1521, mysql 3306, rdp 3389, postgresql 5432, "
            "vnc 5900, redis 6379, elasticsearch 9200 or mongodb 27017."
        ),
        remediation=(
            "Confirm the service should be reachable from this network. Limit "
            "access with firewall rules and require encryption."
        ),
        security_severity="7.0",
        tags=("network", "exposure"),
    ),
    Rule(
        id="FLW-011",
        title="ICMP sweep",
        severity="medium",
        description=(
            f"A single source sent ICMP flows to {ICMP_SWEEP_MIN_HOSTS} or more "
            "distinct destination hosts."
        ),
        remediation=(
            "Confirm the source is an authorized discovery tool. Block ICMP "
            "discovery from untrusted networks."
        ),
        security_severity="5.0",
        tags=("network", "scan", "icmp"),
    ),
    Rule(
        id="FLW-012",
        title="Single host dominates traffic",
        severity="low",
        description=(
            f"At least {CONCENTRATION_MIN_FLOWS} flows exist in the log and one "
            f"source generated {CONCENTRATION_SHARE:.0%} or more of them."
        ),
        remediation=(
            "Check why one host produces most of the traffic. A compromised host, "
            "loop or misconfiguration can cause this."
        ),
        security_severity="2.5",
        tags=("network", "anomaly"),
    ),
)

RULE_BY_ID = {rule.id: rule for rule in RULES}


def _finding(
    rule: Rule,
    file: str,
    detail: str,
    evidence: dict[str, object],
    flow_indexes: Iterable[int],
) -> Finding:
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=file,
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
        evidence=evidence,
        flow_indexes=tuple(flow_indexes),
    )


def _group_by_source(flows: tuple[Flow, ...]) -> dict[str, list[Flow]]:
    groups: dict[str, list[Flow]] = defaultdict(list)
    for flow in flows:
        groups[flow.orig_h].append(flow)
    return groups


def evaluate_flows(flows: Iterable[Flow], file: str = "conn.log") -> tuple[Finding, ...]:
    """Run every rule over the parsed flows and return sorted findings."""
    flow_list = tuple(flows)
    by_source = _group_by_source(flow_list)
    findings: list[Finding] = []

    # FLW-001 Possible port scan.
    for source in sorted(by_source):
        group = by_source[source]
        ports = {flow.resp_port for flow in group if flow.resp_port is not None}
        if len(ports) >= PORT_SCAN_MIN_PORTS:
            findings.append(
                _finding(
                    RULE_BY_ID["FLW-001"],
                    file,
                    f"Source {source} contacted {len(ports)} distinct destination "
                    f"ports (threshold {PORT_SCAN_MIN_PORTS}).",
                    {
                        "source": source,
                        "distinct_ports": len(ports),
                        "threshold": PORT_SCAN_MIN_PORTS,
                    },
                    (flow.index for flow in group),
                )
            )

    # FLW-002 Possible host sweep.
    for source in sorted(by_source):
        group = by_source[source]
        attempts = [f for f in group if f.conn_state in ("S0", "REJ")]
        hosts = {f.resp_h for f in attempts if f.resp_h}
        if len(hosts) >= HOST_SWEEP_MIN_HOSTS:
            findings.append(
                _finding(
                    RULE_BY_ID["FLW-002"],
                    file,
                    f"Source {source} made unanswered connection attempts to "
                    f"{len(hosts)} distinct hosts (threshold "
                    f"{HOST_SWEEP_MIN_HOSTS}).",
                    {
                        "source": source,
                        "distinct_hosts": len(hosts),
                        "threshold": HOST_SWEEP_MIN_HOSTS,
                    },
                    (flow.index for flow in attempts),
                )
            )

    # FLW-003 Possible beaconing.
    beacon_groups: dict[tuple[str, str, int], list[Flow]] = defaultdict(list)
    for flow in flow_list:
        if flow.duration is None or flow.resp_port is None:
            continue
        beacon_groups[(flow.orig_h, flow.resp_h, flow.resp_port)].append(flow)
    for key in sorted(beacon_groups):
        group = beacon_groups[key]
        if len(group) < BEACON_MIN_CONNECTIONS:
            continue
        durations = [flow.duration for flow in group if flow.duration is not None]
        mean = sum(durations) / len(durations)
        spread = (max(durations) - min(durations)) / max(mean, 0.001)
        if spread <= BEACON_MAX_SPREAD:
            source, destination, port = key
            findings.append(
                _finding(
                    RULE_BY_ID["FLW-003"],
                    file,
                    f"Source {source} made {len(group)} connections to "
                    f"{destination}:{port} with low duration spread "
                    f"({spread:.3f}, threshold {BEACON_MAX_SPREAD}).",
                    {
                        "source": source,
                        "destination": destination,
                        "port": port,
                        "connections": len(group),
                        "min_duration": round(min(durations), 3),
                        "max_duration": round(max(durations), 3),
                        "mean_duration": round(mean, 3),
                        "spread": round(spread, 3),
                    },
                    (flow.index for flow in group),
                )
            )

    # FLW-004 Large outbound transfer and FLW-005 Possible data exfiltration.
    for source in sorted(by_source):
        group = by_source[source]
        orig_total = sum(flow.orig_bytes or 0 for flow in group)
        resp_total = sum(flow.resp_bytes or 0 for flow in group)
        indexes = [flow.index for flow in group]
        if orig_total >= LARGE_TRANSFER_BYTES:
            findings.append(
                _finding(
                    RULE_BY_ID["FLW-004"],
                    file,
                    f"Source {source} sent {orig_total:,} bytes in {len(group)} "
                    f"flows (threshold {LARGE_TRANSFER_BYTES:,}).",
                    {
                        "source": source,
                        "orig_bytes": orig_total,
                        "flows": len(group),
                        "threshold": LARGE_TRANSFER_BYTES,
                    },
                    indexes,
                )
            )
        if orig_total >= EXFIL_MIN_BYTES and orig_total >= EXFIL_RATIO * resp_total:
            ratio = round(orig_total / resp_total, 1) if resp_total else None
            findings.append(
                _finding(
                    RULE_BY_ID["FLW-005"],
                    file,
                    f"Source {source} sent {orig_total:,} bytes and received "
                    f"{resp_total:,} bytes (threshold {EXFIL_MIN_BYTES:,} bytes and "
                    f"ratio {EXFIL_RATIO}:1).",
                    {
                        "source": source,
                        "orig_bytes": orig_total,
                        "resp_bytes": resp_total,
                        "ratio": ratio,
                        "threshold_bytes": EXFIL_MIN_BYTES,
                        "threshold_ratio": EXFIL_RATIO,
                    },
                    indexes,
                )
            )

    # FLW-006 Long-lived connection and FLW-007 Cleartext protocol observed.
    for flow in flow_list:
        port = flow.resp_port if flow.resp_port is not None else "n/a"
        if flow.duration is not None and flow.duration > LONG_CONNECTION_SECONDS:
            findings.append(
                _finding(
                    RULE_BY_ID["FLW-006"],
                    file,
                    f"Flow from {flow.orig_h} to {flow.resp_h}:{port} lasted "
                    f"{flow.duration:g} seconds (threshold "
                    f"{LONG_CONNECTION_SECONDS}).",
                    {
                        "source": flow.orig_h,
                        "destination": flow.resp_h,
                        "port": flow.resp_port,
                        "service": flow.service,
                        "duration": flow.duration,
                    },
                    (flow.index,),
                )
            )
        services = [
            part.strip().lower() for part in flow.service.split(",") if part.strip()
        ]
        hits = [service for service in services if service in CLEARTEXT_SERVICES]
        if hits:
            findings.append(
                _finding(
                    RULE_BY_ID["FLW-007"],
                    file,
                    f"Flow {flow.index} from {flow.orig_h} to {flow.resp_h}:{port} "
                    f"used cleartext service {', '.join(hits)}.",
                    {
                        "source": flow.orig_h,
                        "destination": flow.resp_h,
                        "port": flow.resp_port,
                        "service": flow.service,
                        "cleartext": ",".join(hits),
                    },
                    (flow.index,),
                )
            )

    # FLW-008 Rejected-connection flood.
    for source in sorted(by_source):
        group = by_source[source]
        rejected = [flow for flow in group if flow.conn_state == "REJ"]
        if len(rejected) >= REJECTED_FLOOD_MIN:
            findings.append(
                _finding(
                    RULE_BY_ID["FLW-008"],
                    file,
                    f"Source {source} had {len(rejected)} rejected connections "
                    f"(threshold {REJECTED_FLOOD_MIN}).",
                    {
                        "source": source,
                        "rejected_flows": len(rejected),
                        "threshold": REJECTED_FLOOD_MIN,
                    },
                    (flow.index for flow in rejected),
                )
            )

    # FLW-009 Many destinations from one source.
    for source in sorted(by_source):
        group = by_source[source]
        destinations = {flow.resp_h for flow in group if flow.resp_h}
        if len(destinations) >= MANY_DESTINATIONS_MIN:
            findings.append(
                _finding(
                    RULE_BY_ID["FLW-009"],
                    file,
                    f"Source {source} contacted {len(destinations)} distinct "
                    f"destinations (threshold {MANY_DESTINATIONS_MIN}).",
                    {
                        "source": source,
                        "distinct_destinations": len(destinations),
                        "threshold": MANY_DESTINATIONS_MIN,
                    },
                    (flow.index for flow in group),
                )
            )

    # FLW-010 Sensitive service port contacted.
    risky_groups: dict[tuple[str, int], list[Flow]] = defaultdict(list)
    for flow in flow_list:
        if flow.resp_port in RISKY_PORTS:
            risky_groups[(flow.resp_h, flow.resp_port)].append(flow)
    for key in sorted(risky_groups):
        host, port = key
        group = risky_groups[key]
        findings.append(
            _finding(
                RULE_BY_ID["FLW-010"],
                file,
                f"Destination {host}:{port} ({RISKY_PORTS[port]}) appeared in "
                f"{len(group)} flow(s).",
                {
                    "host": host,
                    "port": port,
                    "service": RISKY_PORTS[port],
                    "flows": len(group),
                },
                (flow.index for flow in group),
            )
        )

    # FLW-011 ICMP sweep.
    for source in sorted(by_source):
        group = by_source[source]
        icmp = [flow for flow in group if flow.proto == "icmp"]
        hosts = {flow.resp_h for flow in icmp if flow.resp_h}
        if len(hosts) >= ICMP_SWEEP_MIN_HOSTS:
            findings.append(
                _finding(
                    RULE_BY_ID["FLW-011"],
                    file,
                    f"Source {source} sent ICMP to {len(hosts)} distinct hosts "
                    f"(threshold {ICMP_SWEEP_MIN_HOSTS}).",
                    {
                        "source": source,
                        "distinct_hosts": len(hosts),
                        "icmp_flows": len(icmp),
                        "threshold": ICMP_SWEEP_MIN_HOSTS,
                    },
                    (flow.index for flow in icmp),
                )
            )

    # FLW-012 Single host dominates traffic.
    total = len(flow_list)
    if total >= CONCENTRATION_MIN_FLOWS:
        for source in sorted(by_source):
            group = by_source[source]
            share = len(group) / total
            if share >= CONCENTRATION_SHARE:
                findings.append(
                    _finding(
                        RULE_BY_ID["FLW-012"],
                        file,
                        f"Source {source} generated {len(group)} of {total} flows "
                        f"({share:.0%}).",
                        {
                            "source": source,
                            "flows": len(group),
                            "total_flows": total,
                            "share": round(share, 3),
                            "threshold": CONCENTRATION_SHARE,
                        },
                        (flow.index for flow in group),
                    )
                )

    findings.sort(
        key=lambda finding: (
            -SEVERITY_RANK[finding.severity],
            finding.rule_id,
            finding.flow_indexes[0] if finding.flow_indexes else -1,
        )
    )
    return tuple(findings)
