"""Tests for the flowwatch command line interface."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from flowwatch import __version__
from flowwatch.cli import build_parser, main
from flowwatch.rules import RULES

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def run_cli(args):
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


class VersionAndRulesTests(unittest.TestCase):
    def test_version_flag_exits_zero(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(f"flowwatch {__version__}", out.getvalue())

    def test_rules_command_lists_all_rules(self):
        code, out, err = run_cli(["rules"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out.count("Fix:"), len(RULES))
        self.assertIn("FLW-001", out)
        self.assertIn("FLW-012", out)


class AnalyzeCommandTests(unittest.TestCase):
    def test_normal_example_exits_zero(self):
        code, out, err = run_cli(["analyze", str(EXAMPLES / "normal.log")])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("No findings.", out)
        self.assertIn("10 flows, 71.0 KB, 0 findings", out)

    def test_portscan_example_exits_one(self):
        code, out, err = run_cli(["analyze", str(EXAMPLES / "portscan.log")])
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertIn("[HIGH] FLW-001 Possible port scan", out)
        self.assertIn("22 flows, 10.0 KB, 1 finding", out)

    def test_beacon_example_exits_one_with_seven_findings(self):
        code, out, err = run_cli(["analyze", str(EXAMPLES / "beacon-exfil.log")])
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertIn("13 flows, 12.5 MB, 7 findings", out)
        self.assertIn("critical 1, high 3, medium 3, low 0", out)
        for rule_id in ("FLW-003", "FLW-004", "FLW-005", "FLW-006", "FLW-007", "FLW-010"):
            self.assertIn(rule_id, out)
        self.assertNotIn("FLW-001", out)
        self.assertNotIn("FLW-002", out)

    def test_min_severity_critical_clears_high_only_portscan(self):
        code, out, _ = run_cli(
            ["analyze", str(EXAMPLES / "portscan.log"), "--min-severity", "critical"]
        )
        self.assertEqual(code, 0)
        self.assertIn("FLW-001", out)

    def test_min_severity_critical_still_fails_on_exfiltration(self):
        code, out, _ = run_cli(
            ["analyze", str(EXAMPLES / "beacon-exfil.log"), "--min-severity", "critical"]
        )
        self.assertEqual(code, 1)
        self.assertIn("FLW-005", out)

    def test_min_severity_low_passes_clean_log(self):
        code, _, _ = run_cli(
            ["analyze", str(EXAMPLES / "normal.log"), "--min-severity", "low"]
        )
        self.assertEqual(code, 0)

    def test_min_severity_medium_fails_beacon_example(self):
        code, _, _ = run_cli(
            ["analyze", str(EXAMPLES / "beacon-exfil.log"), "--min-severity", "medium"]
        )
        self.assertEqual(code, 1)

    def test_json_format(self):
        code, out, err = run_cli(
            ["analyze", str(EXAMPLES / "beacon-exfil.log"), "--format", "json"]
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        report = json.loads(out)
        self.assertEqual(report["tool"], "flowwatch")
        self.assertEqual(report["file"], (EXAMPLES / "beacon-exfil.log").as_posix())
        self.assertEqual(report["summary"]["flows"], 13)
        self.assertEqual(len(report["findings"]), 7)
        self.assertEqual(report["summary"]["findings"]["critical"], 1)

    def test_json_format_clean_log(self):
        code, out, _ = run_cli(
            ["analyze", str(EXAMPLES / "normal.log"), "--format", "json"]
        )
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["flows"], 10)


class OutputFileTests(unittest.TestCase):
    def test_output_writes_file_and_prints_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.txt"
            code, out, err = run_cli(
                ["analyze", str(EXAMPLES / "portscan.log"), "-o", str(target)]
            )
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertEqual(err, "")
            self.assertTrue(target.exists())
            self.assertIn("FLW-001", target.read_text(encoding="utf-8"))

    def test_output_file_matches_stdout_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.json"
            run_cli(["analyze", str(EXAMPLES / "normal.log"), "--format", "json", "-o", str(target)])
            _, stdout_text, _ = run_cli(["analyze", str(EXAMPLES / "normal.log"), "--format", "json"])
            self.assertEqual(target.read_text(encoding="utf-8"), stdout_text)

    def test_output_write_error_returns_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "missing-dir" / "report.txt"
            code, out, err = run_cli(
                ["analyze", str(EXAMPLES / "normal.log"), "-o", str(target)]
            )
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("flowwatch: error: cannot write", err)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_file_returns_two(self):
        code, out, err = run_cli(["analyze", str(EXAMPLES / "nope.log")])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("flowwatch: error:", err)
        self.assertIn("no such file or directory", err)

    def test_directory_returns_two(self):
        code, out, err = run_cli(["analyze", str(EXAMPLES)])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("is a directory", err)

    def test_malformed_log_returns_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.log"
            bad.write_text("#fields\tid.orig_h\tid.resp_h\n10.0.0.1\t10.0.0.2\textra\n", encoding="utf-8")
            code, out, err = run_cli(["analyze", str(bad)])
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("expected 2 columns, got 3", err)

    def test_empty_file_returns_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.log"
            empty.write_text("", encoding="utf-8")
            code, out, err = run_cli(["analyze", str(empty)])
            self.assertEqual(code, 2)
            self.assertIn("missing #fields header", err)

    def test_unknown_command_exits_two(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            main(["scan", "x"])
        self.assertEqual(ctx.exception.code, 2)

    def test_invalid_severity_exits_two(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            main(["analyze", str(EXAMPLES / "normal.log"), "--min-severity", "extreme"])
        self.assertEqual(ctx.exception.code, 2)

    def test_invalid_format_exits_two(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            main(["analyze", str(EXAMPLES / "normal.log"), "--format", "xml"])
        self.assertEqual(ctx.exception.code, 2)

    def test_missing_path_arg_exits_two(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            main(["analyze"])
        self.assertEqual(ctx.exception.code, 2)

    def test_no_args_exits_two(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            main([])
        self.assertEqual(ctx.exception.code, 2)


class ParserShapeTests(unittest.TestCase):
    def test_build_parser_prog(self):
        parser = build_parser()
        self.assertEqual(parser.prog, "flowwatch")

    def test_defaults(self):
        args = build_parser().parse_args(["analyze", "conn.log"])
        self.assertEqual(args.format, "text")
        self.assertEqual(args.min_severity, "high")
        self.assertIsNone(args.output)


if __name__ == "__main__":
    unittest.main()
