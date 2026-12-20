"""Tests for the flowwatch detection rules."""

import json
import unittest
from pathlib import Path

from flowwatch.engine import analyze_path
from flowwatch.models import SEVERITIES
from flowwatch.rules import (
    BEACON_MAX_SPREAD,
    BEACON_MIN_CONNECTIONS,
    CLEARTEXT_SERVICES,
    CONCENTRATION_MIN_FLOWS,
    CONCENTRATION_SHARE,
    EXFIL_MIN_BYTES,
    EXFIL_RATIO,
    HOST_SWEEP_MIN_HOSTS,
    ICMP_SWEEP_MIN_HOSTS,
    LARGE_TRANSFER_BYTES,
    LONG_CONNECTION_SECONDS,
    MANY_DESTINATIONS_MIN,
    PORT_SCAN_MIN_PORTS,
    REJECTED_FLOOD_MIN,
    RISKY_PORTS,
    RULE_BY_ID,
    RULES,
)
from support import analyze, by_rule, ids, row

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def varied_durations(count, start=1.0, step=1.3):
    return [str(round(start + index * step, 2)) for index in range(count)]


class RuleCatalogTests(unittest.TestCase):
    def test_twelve_rules_in_catalog_order(self):
        self.assertEqual([rule.id for rule in RULES], [f"FLW-{i:03d}" for i in range(1, 13)])

    def test_rule_ids_are_unique(self):
        self.assertEqual(len({rule.id for rule in RULES}), 12)

    def test_rule_metadata_is_valid(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertTrue(rule.title)
                self.assertIn(rule.severity, SEVERITIES)
                self.assertTrue(rule.description)
                self.assertTrue(rule.remediation)
                self.assertGreater(float(rule.security_severity), 0.0)
                self.assertTrue(rule.tags)
                self.assertIsInstance(rule.tags, tuple)

    def test_rule_by_id_matches_catalog(self):
        for rule in RULES:
            self.assertIs(RULE_BY_ID[rule.id], rule)

    def test_threshold_values(self):
        self.assertEqual(PORT_SCAN_MIN_PORTS, 15)
        self.assertEqual(HOST_SWEEP_MIN_HOSTS, 15)
        self.assertEqual(BEACON_MIN_CONNECTIONS, 8)
        self.assertEqual(BEACON_MAX_SPREAD, 0.25)
        self.assertEqual(LARGE_TRANSFER_BYTES, 10_000_000)
        self.assertEqual(EXFIL_MIN_BYTES, 1_000_000)
        self.assertEqual(EXFIL_RATIO, 10)
        self.assertEqual(LONG_CONNECTION_SECONDS, 3600)
        self.assertEqual(REJECTED_FLOOD_MIN, 20)
        self.assertEqual(MANY_DESTINATIONS_MIN, 20)
        self.assertEqual(ICMP_SWEEP_MIN_HOSTS, 10)
        self.assertEqual(CONCENTRATION_MIN_FLOWS, 50)
        self.assertEqual(CONCENTRATION_SHARE, 0.8)

    def test_cleartext_service_list(self):
        self.assertEqual(CLEARTEXT_SERVICES, ("http", "telnet", "ftp", "pop3", "imap"))

    def test_risky_port_map(self):
        self.assertEqual(len(RISKY_PORTS), 12)
        self.assertEqual(RISKY_PORTS[23], "telnet")
        self.assertEqual(RISKY_PORTS[3389], "rdp")
        self.assertEqual(RISKY_PORTS[6379], "redis")
        self.assertEqual(RISKY_PORTS[27017], "mongodb")

    def test_empty_log_has_no_findings(self):
        result = analyze([])
        self.assertEqual(result.findings, ())
        self.assertEqual(result.summary.flows, 0)

    def test_findings_are_json_serializable(self):
        rows = [row(resp_p="23", service="telnet", orig_bytes="1250000", resp_bytes="100", duration="4000")]
        findings = analyze(rows).findings
        dumped = json.dumps([finding.to_dict() for finding in findings])
        self.assertGreater(len(dumped), 0)

    def test_findings_sorted_by_severity_then_rule_id(self):
        rows = [row(resp_p="80", service="http", orig_bytes="1000000", resp_bytes="100")]
        self.assertEqual(ids(analyze(rows).findings), ["FLW-005", "FLW-007"])

    def test_same_severity_sorted_by_rule_id(self):
        rows = [row(resp_p=str(1000 + i)) for i in range(14)] + [row(resp_p="23")]
        self.assertEqual(ids(analyze(rows).findings), ["FLW-001", "FLW-010"])


class PortScanTests(unittest.TestCase):
    def test_15_distinct_ports_match(self):
        rows = [row(resp_p=str(1000 + i)) for i in range(15)]
        findings = by_rule(rows, "FLW-001")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.title, "Possible port scan")
        self.assertEqual(
            finding.evidence,
            {"source": "10.0.0.1", "distinct_ports": 15, "threshold": 15},
        )
        self.assertEqual(finding.flow_indexes, tuple(range(15)))
        self.assertIn("15 distinct destination ports", finding.detail)
        self.assertTrue(finding.remediation.startswith("Confirm the source"))

    def test_14_distinct_ports_no_match(self):
        rows = [row(resp_p=str(1000 + i)) for i in range(14)]
        self.assertEqual(by_rule(rows, "FLW-001"), [])

    def test_duplicate_ports_count_once(self):
        rows = [row(resp_p=str(1000 + (i % 5))) for i in range(20)]
        self.assertEqual(by_rule(rows, "FLW-001"), [])

    def test_missing_ports_ignored(self):
        rows = [row(resp_p="-") for i in range(15)]
        self.assertEqual(by_rule(rows, "FLW-001"), [])

    def test_two_sources_flagged_separately(self):
        rows = [row(orig="10.0.0.1", resp_p=str(1000 + i)) for i in range(15)]
        rows += [row(orig="10.0.0.5", resp_p=str(2000 + i)) for i in range(15)]
        findings = by_rule(rows, "FLW-001")
        self.assertEqual(len(findings), 2)
        self.assertEqual({f.evidence["source"] for f in findings}, {"10.0.0.1", "10.0.0.5"})

    def test_flow_indexes_include_all_source_flows(self):
        rows = [row(resp_p=str(1000 + i)) for i in range(15)] + [row(resp_p="1000")]
        findings = by_rule(rows, "FLW-001")
        self.assertEqual(len(findings[0].flow_indexes), 16)


class HostSweepTests(unittest.TestCase):
    def test_15_hosts_unanswered_match(self):
        rows = [row(resp=f"10.0.1.{i}", conn_state="S0", resp_p="80") for i in range(1, 16)]
        findings = by_rule(rows, "FLW-002")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(
            finding.evidence,
            {"source": "10.0.0.1", "distinct_hosts": 15, "threshold": 15},
        )
        self.assertEqual(finding.flow_indexes, tuple(range(15)))
        self.assertIn("15 distinct hosts", finding.detail)

    def test_14_hosts_no_match(self):
        rows = [row(resp=f"10.0.1.{i}", conn_state="S0") for i in range(1, 15)]
        self.assertEqual(by_rule(rows, "FLW-002"), [])

    def test_successful_connections_not_counted(self):
        rows = [row(resp=f"10.0.1.{i}", conn_state="SF") for i in range(1, 16)]
        self.assertEqual(by_rule(rows, "FLW-002"), [])

    def test_mixed_s0_and_rej_count(self):
        rows = [row(resp=f"10.0.1.{i}", conn_state="S0") for i in range(1, 9)]
        rows += [row(resp=f"10.0.1.{i}", conn_state="REJ") for i in range(9, 16)]
        findings = by_rule(rows, "FLW-002")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["distinct_hosts"], 15)
        self.assertEqual(len(findings[0].flow_indexes), 15)

    def test_same_host_repeated_not_counted(self):
        rows = [row(resp="10.0.1.1", conn_state="S0") for _ in range(20)]
        self.assertEqual(by_rule(rows, "FLW-002"), [])


class BeaconTests(unittest.TestCase):
    def test_8_similar_durations_match(self):
        rows = [row(duration=str(10.0 + i * 0.05), uid=f"B{i}") for i in range(8)]
        findings = by_rule(rows, "FLW-003")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.evidence["source"], "10.0.0.1")
        self.assertEqual(finding.evidence["destination"], "10.0.0.2")
        self.assertEqual(finding.evidence["port"], 443)
        self.assertEqual(finding.evidence["connections"], 8)
        self.assertLessEqual(finding.evidence["spread"], BEACON_MAX_SPREAD)
        self.assertEqual(finding.flow_indexes, tuple(range(8)))
        self.assertIn("8 connections to 10.0.0.2:443", finding.detail)

    def test_7_connections_no_match(self):
        rows = [row(duration=str(10.0 + i * 0.05)) for i in range(7)]
        self.assertEqual(by_rule(rows, "FLW-003"), [])

    def test_wide_duration_spread_no_match(self):
        durations = ["1", "2", "4", "8", "16", "32", "64", "128"]
        rows = [row(duration=d) for d in durations]
        self.assertEqual(by_rule(rows, "FLW-003"), [])

    def test_identical_durations_match(self):
        rows = [row(duration="5.0") for _ in range(8)]
        findings = by_rule(rows, "FLW-003")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["spread"], 0.0)

    def test_missing_durations_are_ignored(self):
        rows = [row(duration=str(10.0 + i * 0.05)) for i in range(7)]
        rows += [row(duration="-") for _ in range(3)]
        self.assertEqual(by_rule(rows, "FLW-003"), [])

    def test_port_split_prevents_match(self):
        rows = [row(resp_p="443", duration=str(10.0 + i * 0.05)) for i in range(4)]
        rows += [row(resp_p="8443", duration=str(10.0 + i * 0.05)) for i in range(4)]
        self.assertEqual(by_rule(rows, "FLW-003"), [])

    def test_destination_split_prevents_match(self):
        rows = [row(resp="10.0.0.2", duration=str(10.0 + i * 0.05)) for i in range(4)]
        rows += [row(resp="10.0.0.3", duration=str(10.0 + i * 0.05)) for i in range(4)]
        self.assertEqual(by_rule(rows, "FLW-003"), [])

    def test_single_outlier_breaks_match(self):
        durations = ["10.0"] * 7 + ["20.0"]
        rows = [row(duration=d) for d in durations]
        self.assertEqual(by_rule(rows, "FLW-003"), [])

    def test_evidence_rounding(self):
        rows = [row(duration=str(12.0 + i * 0.02)) for i in range(10)]
        evidence = by_rule(rows, "FLW-003")[0].evidence
        self.assertEqual(evidence["min_duration"], 12.0)
        self.assertEqual(evidence["max_duration"], 12.18)
        self.assertEqual(evidence["mean_duration"], 12.09)
        self.assertEqual(evidence["spread"], 0.015)


class LargeTransferTests(unittest.TestCase):
    def test_10_megabytes_outbound_match(self):
        rows = [
            row(orig_bytes="1000000", resp_bytes="500000", duration=d)
            for d in varied_durations(10)
        ]
        findings = analyze(rows).findings
        self.assertEqual(ids(findings), ["FLW-004"])
        finding = findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(
            finding.evidence,
            {"source": "10.0.0.1", "orig_bytes": 10_000_000, "flows": 10, "threshold": 10_000_000},
        )
        self.assertIn("10,000,000 bytes", finding.detail)

    def test_below_threshold_no_match(self):
        rows = [row(orig_bytes="1000000", resp_bytes="600000", duration=d) for d in varied_durations(9)]
        rows.append(row(orig_bytes="999999", resp_bytes="600000", duration="99.0"))
        self.assertEqual(by_rule(rows, "FLW-004"), [])

    def test_missing_bytes_treated_as_zero(self):
        rows = [row(orig_bytes="-", duration=d) for d in varied_durations(15)]
        self.assertEqual(by_rule(rows, "FLW-004"), [])

    def test_aggregated_across_flows(self):
        rows = [
            row(orig_bytes="6000000", resp_bytes="600000", duration="1.0"),
            row(orig_bytes="4000000", resp_bytes="600000", duration="3.5"),
        ]
        self.assertEqual(ids(analyze(rows).findings), ["FLW-004"])


class ExfiltrationTests(unittest.TestCase):
    def test_large_asymmetric_transfer_is_critical(self):
        rows = [row(orig_bytes="1000000", resp_bytes="100")]
        findings = by_rule(rows, "FLW-005")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.title, "Possible data exfiltration")
        self.assertEqual(finding.evidence["orig_bytes"], 1_000_000)
        self.assertEqual(finding.evidence["resp_bytes"], 100)
        self.assertEqual(finding.evidence["ratio"], 10000.0)
        self.assertEqual(finding.evidence["threshold_bytes"], 1_000_000)
        self.assertEqual(finding.evidence["threshold_ratio"], 10)
        self.assertIn("1,000,000 bytes", finding.detail)
        self.assertIn("received 100 bytes", finding.detail)

    def test_exact_10x_ratio_matches(self):
        rows = [row(orig_bytes="1000000", resp_bytes="100000")]
        findings = by_rule(rows, "FLW-005")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["ratio"], 10.0)

    def test_below_10x_ratio_no_match(self):
        rows = [row(orig_bytes="1000000", resp_bytes="100001")]
        self.assertEqual(by_rule(rows, "FLW-005"), [])

    def test_below_minimum_bytes_no_match(self):
        rows = [row(orig_bytes="999999", resp_bytes="0")]
        self.assertEqual(by_rule(rows, "FLW-005"), [])

    def test_missing_response_bytes_treated_as_zero(self):
        rows = [row(orig_bytes="1000000", resp_bytes="-")]
        findings = by_rule(rows, "FLW-005")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["resp_bytes"], 0)
        self.assertIsNone(findings[0].evidence["ratio"])

    def test_aggregated_per_source(self):
        rows = [
            row(orig_bytes="600000", resp_bytes="0", duration="1.0"),
            row(orig_bytes="500000", resp_bytes="0", duration="3.5"),
        ]
        findings = by_rule(rows, "FLW-005")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["orig_bytes"], 1_100_000)
        self.assertEqual(findings[0].flow_indexes, (0, 1))

    def test_sources_are_not_combined(self):
        rows = [
            row(orig="10.0.0.1", orig_bytes="900000", resp_bytes="0"),
            row(orig="10.0.0.5", orig_bytes="900000", resp_bytes="0"),
        ]
        self.assertEqual(by_rule(rows, "FLW-005"), [])

    def test_ratio_uses_source_totals(self):
        rows = [
            row(orig_bytes="1200000", resp_bytes="50000", duration="1.0"),
            row(orig_bytes="0", resp_bytes="60000", duration="3.5"),
        ]
        findings = by_rule(rows, "FLW-005")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["ratio"], 10.9)

    def test_just_below_ratio_boundary_no_match(self):
        rows = [row(orig_bytes="1000000", resp_bytes="100100")]
        self.assertEqual(by_rule(rows, "FLW-005"), [])


class LongConnectionTests(unittest.TestCase):
    def test_over_one_hour_matches(self):
        rows = [row(duration="3601")]
        findings = by_rule(rows, "FLW-006")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.evidence["duration"], 3601.0)
        self.assertEqual(finding.evidence["port"], 443)
        self.assertEqual(finding.flow_indexes, (0,))
        self.assertIn("3601 seconds", finding.detail)

    def test_exactly_one_hour_no_match(self):
        self.assertEqual(by_rule([row(duration="3600")], "FLW-006"), [])

    def test_just_over_one_hour_matches(self):
        self.assertEqual(len(by_rule([row(duration="3600.001")], "FLW-006")), 1)

    def test_missing_duration_no_match(self):
        self.assertEqual(by_rule([row(duration="-")], "FLW-006"), [])

    def test_two_long_flows_two_findings(self):
        rows = [row(duration="4000", uid="A"), row(duration="5000", uid="B", resp_p="8443")]
        findings = by_rule(rows, "FLW-006")
        self.assertEqual(len(findings), 2)
        self.assertEqual([f.flow_indexes for f in findings], [(0,), (1,)])


class CleartextTests(unittest.TestCase):
    def test_each_cleartext_service_matches(self):
        for service in CLEARTEXT_SERVICES:
            with self.subTest(service=service):
                rows = [row(service=service, resp_p="8080")]
                findings = by_rule(rows, "FLW-007")
                self.assertEqual(len(findings), 1)
                finding = findings[0]
                self.assertEqual(finding.severity, "medium")
                self.assertEqual(finding.evidence["cleartext"], service)
                self.assertIn(service, finding.detail)

    def test_encrypted_services_no_match(self):
        for service in ("ssl", "dns", "ssh", "smtp", "(empty)"):
            with self.subTest(service=service):
                self.assertEqual(by_rule([row(service=service)], "FLW-007"), [])

    def test_comma_service_list_matches(self):
        findings = by_rule([row(service="ssl,http")], "FLW-007")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["cleartext"], "http")
        self.assertEqual(findings[0].evidence["service"], "ssl,http")

    def test_uppercase_service_matches(self):
        findings = by_rule([row(service="HTTP")], "FLW-007")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["cleartext"], "http")

    def test_multiple_cleartext_services_in_one_flow(self):
        findings = by_rule([row(service="http, ftp")], "FLW-007")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["cleartext"], "http,ftp")

    def test_missing_service_no_match(self):
        self.assertEqual(by_rule([row(service="-")], "FLW-007"), [])

    def test_one_finding_per_flow(self):
        rows = [
            row(service="http", resp_p="8080"),
            row(service="ftp", resp_p="8081"),
        ]
        findings = by_rule(rows, "FLW-007")
        self.assertEqual(len(findings), 2)
        self.assertEqual([f.flow_indexes for f in findings], [(0,), (1,)])


class RejectedFloodTests(unittest.TestCase):
    def test_20_rejected_flows_match(self):
        rows = [
            row(conn_state="REJ", duration=d)
            for d in varied_durations(20)
        ]
        findings = by_rule(rows, "FLW-008")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(
            finding.evidence,
            {"source": "10.0.0.1", "rejected_flows": 20, "threshold": 20},
        )
        self.assertEqual(finding.flow_indexes, tuple(range(20)))
        self.assertIn("20 rejected connections", finding.detail)

    def test_19_rejected_flows_no_match(self):
        rows = [row(conn_state="REJ", duration=d) for d in varied_durations(19)]
        self.assertEqual(by_rule(rows, "FLW-008"), [])

    def test_split_across_sources_no_match(self):
        rows = []
        for index, duration in enumerate(varied_durations(20)):
            origin = "10.0.0.1" if index % 2 == 0 else "10.0.0.5"
            rows.append(row(orig=origin, conn_state="REJ", duration=duration))
        self.assertEqual(by_rule(rows, "FLW-008"), [])

    def test_other_states_not_counted(self):
        rows = [row(conn_state="SF", duration=d) for d in varied_durations(25)]
        self.assertEqual(by_rule(rows, "FLW-008"), [])

    def test_indexes_only_include_rejected_flows(self):
        rows = [row(conn_state="SF", duration="0.5")]
        rows += [row(conn_state="REJ", duration=d) for d in varied_durations(20)]
        findings = by_rule(rows, "FLW-008")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].flow_indexes, tuple(range(1, 21)))


class ManyDestinationsTests(unittest.TestCase):
    def test_20_destinations_match(self):
        rows = [row(resp=f"10.0.2.{i}") for i in range(1, 21)]
        findings = by_rule(rows, "FLW-009")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "low")
        self.assertEqual(
            finding.evidence,
            {"source": "10.0.0.1", "distinct_destinations": 20, "threshold": 20},
        )
        self.assertIn("20 distinct destinations", finding.detail)

    def test_19_destinations_no_match(self):
        rows = [row(resp=f"10.0.2.{i}") for i in range(1, 20)]
        self.assertEqual(by_rule(rows, "FLW-009"), [])

    def test_duplicate_destinations_not_counted(self):
        rows = [row(resp=f"10.0.2.{i % 5}", duration=str(1 + i * 0.7)) for i in range(25)]
        self.assertEqual(by_rule(rows, "FLW-009"), [])

    def test_sources_are_separate(self):
        rows = [row(orig="10.0.0.1", resp=f"10.0.2.{i}") for i in range(1, 21)]
        rows += [row(orig="10.0.0.5", resp=f"10.0.3.{i}") for i in range(1, 21)]
        findings = by_rule(rows, "FLW-009")
        self.assertEqual(len(findings), 2)
        self.assertEqual({f.evidence["source"] for f in findings}, {"10.0.0.1", "10.0.0.5"})


class RiskyPortTests(unittest.TestCase):
    def test_every_risky_port_matches(self):
        for port, label in RISKY_PORTS.items():
            with self.subTest(port=port):
                rows = [row(resp_p=str(port), service="ssl")]
                findings = by_rule(rows, "FLW-010")
                self.assertEqual(len(findings), 1)
                finding = findings[0]
                self.assertEqual(finding.severity, "high")
                self.assertEqual(
                    finding.evidence,
                    {"host": "10.0.0.2", "port": port, "service": label, "flows": 1},
                )
                self.assertIn(f"{port} ({label})", finding.detail)

    def test_non_risky_ports_no_match(self):
        for port in ("22", "53", "80", "443", "8080", "8443"):
            with self.subTest(port=port):
                self.assertEqual(by_rule([row(resp_p=port)], "FLW-010"), [])

    def test_same_host_and_port_grouped(self):
        rows = [row(resp_p="23", service="ssl") for _ in range(3)]
        findings = by_rule(rows, "FLW-010")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["flows"], 3)
        self.assertEqual(findings[0].flow_indexes, (0, 1, 2))

    def test_different_hosts_separate(self):
        rows = [
            row(resp="10.0.0.2", resp_p="23", service="ssl"),
            row(resp="10.0.0.3", resp_p="23", service="ssl"),
        ]
        findings = by_rule(rows, "FLW-010")
        self.assertEqual(len(findings), 2)
        self.assertEqual({f.evidence["host"] for f in findings}, {"10.0.0.2", "10.0.0.3"})

    def test_missing_service_still_matches(self):
        findings = by_rule([row(resp_p="3389", service="-")], "FLW-010")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["service"], "rdp")


class IcmpSweepTests(unittest.TestCase):
    def sweep_rows(self, count):
        return [
            row(
                proto="icmp",
                resp=f"10.0.3.{i}",
                resp_p="-",
                service="-",
                duration="-",
                orig_bytes="84",
                resp_bytes="84",
            )
            for i in range(1, count + 1)
        ]

    def test_10_hosts_match(self):
        findings = by_rule(self.sweep_rows(10), "FLW-011")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(
            finding.evidence,
            {"source": "10.0.0.1", "distinct_hosts": 10, "icmp_flows": 10, "threshold": 10},
        )
        self.assertEqual(finding.flow_indexes, tuple(range(10)))
        self.assertIn("ICMP to 10 distinct hosts", finding.detail)

    def test_9_hosts_no_match(self):
        self.assertEqual(by_rule(self.sweep_rows(9), "FLW-011"), [])

    def test_tcp_is_not_icmp(self):
        rows = [
            row(proto="tcp", resp=f"10.0.3.{i}", resp_p="-", service="-")
            for i in range(1, 11)
        ]
        self.assertEqual(by_rule(rows, "FLW-011"), [])

    def test_repeated_hosts_not_counted(self):
        rows = [
            row(proto="icmp", resp=f"10.0.3.{(i % 5) + 1}", resp_p="-", service="-", duration=str(1 + i * 0.4))
            for i in range(10)
        ]
        self.assertEqual(by_rule(rows, "FLW-011"), [])

    def test_12_hosts_match(self):
        findings = by_rule(self.sweep_rows(12), "FLW-011")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["distinct_hosts"], 12)
        self.assertEqual(findings[0].evidence["icmp_flows"], 12)


class ConcentrationTests(unittest.TestCase):
    def test_50_flows_single_source_matches(self):
        rows = [row(duration=d) for d in varied_durations(50)]
        result = analyze(rows)
        self.assertEqual(ids(result.findings), ["FLW-012"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "low")
        self.assertEqual(
            finding.evidence,
            {
                "source": "10.0.0.1",
                "flows": 50,
                "total_flows": 50,
                "share": 1.0,
                "threshold": 0.8,
            },
        )
        self.assertIn("50 of 50 flows (100%)", finding.detail)

    def test_49_flows_no_match(self):
        rows = [row(duration=d) for d in varied_durations(49)]
        self.assertEqual(by_rule(rows, "FLW-012"), [])

    def test_exactly_80_percent_matches(self):
        rows = [row(duration=d) for d in varied_durations(40)]
        rows += [
            row(orig="10.0.0.5", duration=d)
            for d in varied_durations(10, start=40.0)
        ]
        result = analyze(rows)
        self.assertEqual(ids(result.findings), ["FLW-012"])
        finding = result.findings[0]
        self.assertEqual(finding.evidence["source"], "10.0.0.1")
        self.assertEqual(finding.evidence["flows"], 40)
        self.assertEqual(finding.evidence["share"], 0.8)

    def test_below_80_percent_no_match(self):
        rows = [row(duration=d) for d in varied_durations(39)]
        rows += [
            row(orig="10.0.0.5", duration=d)
            for d in varied_durations(11, start=40.0)
        ]
        self.assertEqual(by_rule(rows, "FLW-012"), [])

    def test_even_split_no_match(self):
        rows = [row(duration=d) for d in varied_durations(25)]
        rows += [
            row(orig="10.0.0.5", duration=d)
            for d in varied_durations(25, start=40.0)
        ]
        self.assertEqual(by_rule(rows, "FLW-012"), [])

    def test_85_percent_matches(self):
        rows = [row(duration=d) for d in varied_durations(85)]
        rows += [
            row(orig="10.0.0.5", duration=d)
            for d in varied_durations(15, start=100.0)
        ]
        findings = by_rule(rows, "FLW-012")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["share"], 0.85)


class ExampleIntegrationTests(unittest.TestCase):
    def test_normal_example_is_clean(self):
        result = analyze_path(EXAMPLES / "normal.log")
        self.assertEqual(result.findings, ())
        self.assertEqual(result.summary.flows, 10)

    def test_portscan_example_only_flags_port_scan(self):
        result = analyze_path(EXAMPLES / "portscan.log")
        self.assertEqual(ids(result.findings), ["FLW-001"])
        self.assertEqual(result.findings[0].evidence["distinct_ports"], 20)
        self.assertEqual(result.summary.flows, 22)

    def test_beacon_example_findings(self):
        result = analyze_path(EXAMPLES / "beacon-exfil.log")
        self.assertEqual(
            ids(result.findings),
            [
                "FLW-005",
                "FLW-003",
                "FLW-004",
                "FLW-010",
                "FLW-006",
                "FLW-007",
                "FLW-007",
            ],
        )
        self.assertEqual(result.summary_counts(), {
            "total": 7,
            "critical": 1,
            "high": 3,
            "medium": 3,
            "low": 0,
        })
        self.assertEqual(result.summary.flows, 13)


if __name__ == "__main__":
    unittest.main()
