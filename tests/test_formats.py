"""Tests for the text and JSON renderers."""

import json
import unittest

from flowwatch import __version__
from flowwatch.formats import (
    FORMATS,
    build_report,
    format_json,
    format_rules_text,
    format_text,
    human_bytes,
    render,
)
from flowwatch.rules import RULES
from flowwatch.engine import analyze_text
from support import analyze, row


def scan_rows():
    return [row(resp_p=str(1000 + i)) for i in range(15)]


class HumanBytesTests(unittest.TestCase):
    def test_zero_bytes(self):
        self.assertEqual(human_bytes(0), "0 B")

    def test_small_bytes(self):
        self.assertEqual(human_bytes(999), "999 B")

    def test_kilobytes(self):
        self.assertEqual(human_bytes(1000), "1.0 KB")

    def test_fractional_kilobytes(self):
        self.assertEqual(human_bytes(1500), "1.5 KB")

    def test_megabytes(self):
        self.assertEqual(human_bytes(12_500_000), "12.5 MB")

    def test_gigabytes(self):
        self.assertEqual(human_bytes(1_500_000_000), "1.5 GB")

    def test_none(self):
        self.assertEqual(human_bytes(None), "n/a")


class TextFormatTests(unittest.TestCase):
    def test_header_single_flow(self):
        text = format_text(analyze([row()]))
        self.assertIn(
            f"flowwatch {__version__}: analyzed test.log, 1 flow, 300 B, "
            "0 findings (critical 0, high 0, medium 0, low 0)",
            text,
        )

    def test_summary_block(self):
        text = format_text(analyze([row()]))
        self.assertIn("Summary", text)
        self.assertIn("  Sources: 1 | Destinations: 1 | Time span: 0 s", text)
        self.assertIn(
            "  Bytes: 300 B total (sent 100 B, received 200 B)", text
        )
        self.assertIn("  Protocols: tcp 1", text)
        self.assertIn("  Services: ssl 1", text)
        self.assertIn("  Top talkers: 10.0.0.1 (300 B, 1 flow)", text)
        self.assertIn("  Top destination ports: 443 (1)", text)

    def test_zero_findings_message(self):
        text = format_text(analyze([row()]))
        self.assertIn("No findings.", text)
        self.assertEqual(text.count("No findings."), 1)

    def test_text_ends_with_newline(self):
        self.assertTrue(format_text(analyze([row()])).endswith("\n"))

    def test_zero_flow_log(self):
        result = analyze_text("#fields\tid.orig_h\tid.resp_h\n")
        text = format_text(result)
        self.assertIn("0 flows, 0 B, 0 findings", text)
        self.assertIn("Time span: n/a", text)
        self.assertIn("Protocols: none", text)
        self.assertIn("Services: none", text)
        self.assertIn("Top talkers: none", text)
        self.assertIn("Top destination ports: none", text)
        self.assertIn("No findings.", text)

    def test_time_span_two_flows(self):
        rows = [row(ts="100.0"), row(ts="150.5", resp_p="80")]
        text = format_text(analyze(rows))
        self.assertIn("Time span: 50.5 s", text)

    def test_finding_block_format(self):
        text = format_text(analyze(scan_rows()))
        self.assertIn(
            "[HIGH] FLW-001 Possible port scan - test.log "
            "(flows 0, 1, 2, 3, 4, 5, ... 15 total)",
            text,
        )
        self.assertIn(
            "  Source 10.0.0.1 contacted 15 distinct destination ports "
            "(threshold 15).",
            text,
        )
        self.assertIn(
            "  Evidence: source=10.0.0.1; distinct_ports=15; threshold=15", text
        )
        self.assertIn("  Fix: Confirm the source is an authorized scanner.", text)
        self.assertIn(" 1 finding (critical 0, high 1, medium 0, low 0)", text)

    def test_finding_block_single_flow_ref(self):
        rows = [row(), row(resp_p="23")]
        text = format_text(analyze(rows))
        self.assertIn("[HIGH] FLW-010 Sensitive service port contacted - test.log (flow 1)", text)

    def test_finding_block_compact_flow_refs(self):
        rows = [
            row(duration=str(10.0 + i * 0.05), uid=f"B{i}")
            for i in range(8)
        ]
        text = format_text(analyze(rows))
        self.assertIn(
            "[HIGH] FLW-003 Possible beaconing - test.log "
            "(flows 0, 1, 2, 3, 4, 5, 6, 7)",
            text,
        )

    def test_multiple_findings_are_rendered(self):
        rows = [
            row(resp_p="23", service="telnet", orig_bytes="1000000", resp_bytes="100"),
        ]
        text = format_text(analyze(rows))
        self.assertIn("[CRITICAL] FLW-005 Possible data exfiltration", text)
        self.assertIn("[HIGH] FLW-010 Sensitive service port contacted", text)
        self.assertIn("[MEDIUM] FLW-007 Cleartext protocol observed", text)
        self.assertLess(text.index("FLW-005"), text.index("FLW-010"))
        self.assertLess(text.index("FLW-010"), text.index("FLW-007"))


class JsonFormatTests(unittest.TestCase):
    def test_top_level_keys(self):
        report = build_report(analyze([row()]))
        self.assertEqual(
            list(report.keys()),
            ["tool", "version", "file", "fields", "summary", "findings"],
        )

    def test_metadata(self):
        report = build_report(analyze([row()]))
        self.assertEqual(report["tool"], "flowwatch")
        self.assertEqual(report["version"], __version__)
        self.assertEqual(report["file"], "test.log")
        self.assertEqual(len(report["fields"]), 13)

    def test_summary_keys(self):
        summary = build_report(analyze([row()]))["summary"]
        self.assertEqual(
            list(summary.keys()),
            [
                "flows",
                "total_bytes",
                "orig_bytes",
                "resp_bytes",
                "unique_sources",
                "unique_destinations",
                "time_span_seconds",
                "protocols",
                "services",
                "top_talkers",
                "top_destination_ports",
                "findings",
            ],
        )

    def test_summary_values(self):
        summary = build_report(analyze([row()]))["summary"]
        self.assertEqual(summary["flows"], 1)
        self.assertEqual(summary["total_bytes"], 300)
        self.assertEqual(summary["orig_bytes"], 100)
        self.assertEqual(summary["resp_bytes"], 200)
        self.assertEqual(summary["unique_sources"], 1)
        self.assertEqual(summary["unique_destinations"], 1)
        self.assertEqual(summary["time_span_seconds"], 0.0)
        self.assertEqual(summary["protocols"], {"tcp": 1})
        self.assertEqual(summary["services"], {"ssl": 1})
        self.assertEqual(
            summary["top_talkers"],
            [{"host": "10.0.0.1", "bytes": 300, "flows": 1}],
        )
        self.assertEqual(
            summary["top_destination_ports"], [{"port": 443, "flows": 1}]
        )
        self.assertEqual(
            summary["findings"],
            {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
        )

    def test_finding_shape(self):
        report = build_report(analyze(scan_rows()))
        finding = report["findings"][0]
        self.assertEqual(
            list(finding.keys()),
            [
                "rule_id",
                "severity",
                "file",
                "title",
                "detail",
                "remediation",
                "evidence",
                "flow_indexes",
            ],
        )
        self.assertEqual(finding["rule_id"], "FLW-001")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["file"], "test.log")
        self.assertEqual(finding["title"], "Possible port scan")
        self.assertEqual(finding["evidence"]["distinct_ports"], 15)
        self.assertEqual(finding["flow_indexes"], list(range(15)))

    def test_summary_finding_counts(self):
        report = build_report(analyze(scan_rows()))
        self.assertEqual(
            report["summary"]["findings"],
            {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0},
        )

    def test_json_round_trip(self):
        result = analyze(scan_rows())
        text = format_json(result)
        self.assertEqual(json.loads(text), build_report(result))
        self.assertTrue(text.endswith("\n"))

    def test_zero_findings_report(self):
        report = build_report(analyze([row()]))
        self.assertEqual(report["findings"], [])

    def test_report_is_json_serializable_for_complex_log(self):
        rows = [
            row(resp_p="23", service="telnet", orig_bytes="1000000", resp_bytes="100"),
            row(resp_p="80", service="http", duration="4000"),
        ]
        report = build_report(analyze(rows))
        json.dumps(report)
        self.assertGreaterEqual(len(report["findings"]), 3)


class RenderDispatchTests(unittest.TestCase):
    def test_formats_tuple(self):
        self.assertEqual(FORMATS, ("text", "json"))

    def test_render_each_format(self):
        result = analyze(scan_rows())
        self.assertEqual(render(result, "text"), format_text(result))
        self.assertEqual(render(result, "json"), format_json(result))

    def test_render_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(analyze([row()]), "sarif")


class RulesTextTests(unittest.TestCase):
    def test_lists_every_rule_with_fix(self):
        text = format_rules_text()
        self.assertEqual(text.count("Fix:"), len(RULES))
        for rule in RULES:
            self.assertIn(f"{rule.id}  {rule.severity}", text)
            self.assertIn(rule.title, text)
            self.assertIn(rule.description, text)

    def test_rules_text_ends_with_newline(self):
        self.assertTrue(format_rules_text().endswith("\n"))

    def test_rule_count_is_twelve(self):
        self.assertEqual(len(RULES), 12)
        self.assertEqual(format_rules_text().count("Fix:"), 12)


if __name__ == "__main__":
    unittest.main()
