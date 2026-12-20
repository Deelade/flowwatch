"""Tests for the Zeek conn.log parser."""

import tempfile
import unittest
from pathlib import Path

from flowwatch.models import FlowError
from flowwatch.parser import REQUIRED_FIELDS, load_conn_log, parse_conn_log
from support import BASE_FIELDS, log_text, row

ROOT = Path(__file__).resolve().parents[1]


class ParseHeaderTests(unittest.TestCase):
    def test_fields_are_parsed_in_order(self):
        parsed = parse_conn_log(
            "#fields\tts\tuid\tid.orig_h\tid.resp_h\n1.0\tC1\t10.0.0.1\t10.0.0.2\n"
        )
        self.assertEqual(parsed.fields, ("ts", "uid", "id.orig_h", "id.resp_h"))

    def test_header_only_log_has_no_flows(self):
        parsed = parse_conn_log("#fields\tid.orig_h\tid.resp_h\n")
        self.assertEqual(parsed.flows, ())
        self.assertEqual(parsed.fields, ("id.orig_h", "id.resp_h"))

    def test_required_fields_constant(self):
        self.assertEqual(REQUIRED_FIELDS, ("id.orig_h", "id.resp_h"))

    def test_metadata_lines_are_ignored(self):
        text = log_text([row()])
        parsed = parse_conn_log(text, "conn.log")
        self.assertEqual(len(parsed.flows), 1)

    def test_blank_lines_are_ignored(self):
        text = "#fields\tid.orig_h\tid.resp_h\n\n\n10.0.0.1\t10.0.0.2\n\n"
        parsed = parse_conn_log(text)
        self.assertEqual(len(parsed.flows), 1)

    def test_types_and_close_lines_are_ignored(self):
        text = (
            "#fields\tid.orig_h\tid.resp_h\n"
            "#types\taddr\taddr\n"
            "10.0.0.1\t10.0.0.2\n"
            "#close\t2026-12-19-08-10-00\n"
        )
        parsed = parse_conn_log(text)
        self.assertEqual(len(parsed.flows), 1)

    def test_space_separated_fields_header_fallback(self):
        parsed = parse_conn_log("#fields id.orig_h id.resp_h\n10.0.0.1\t10.0.0.2\n")
        self.assertEqual(parsed.fields, ("id.orig_h", "id.resp_h"))
        self.assertEqual(parsed.flows[0].resp_h, "10.0.0.2")

    def test_empty_fields_header_raises(self):
        with self.assertRaises(FlowError) as ctx:
            parse_conn_log("#fields\t\t\n")
        self.assertIn("empty #fields header", str(ctx.exception))

    def test_data_before_header_raises(self):
        with self.assertRaises(FlowError) as ctx:
            parse_conn_log("10.0.0.1\t10.0.0.2\n")
        self.assertIn("line 1: data row before #fields header", str(ctx.exception))

    def test_missing_header_raises(self):
        with self.assertRaises(FlowError) as ctx:
            parse_conn_log("#separator \\x09\n")
        self.assertIn("missing #fields header", str(ctx.exception))

    def test_missing_orig_h_column_raises(self):
        with self.assertRaises(FlowError) as ctx:
            parse_conn_log("#fields\tid.resp_h\tts\n10.0.0.2\t1.0\n")
        message = str(ctx.exception)
        self.assertIn("missing required column(s): id.orig_h", message)
        self.assertNotIn("id.resp_h,", message)

    def test_missing_both_required_columns_lists_both(self):
        with self.assertRaises(FlowError) as ctx:
            parse_conn_log("#fields\tts\tservice\n1.0\tssl\n")
        message = str(ctx.exception)
        self.assertIn("id.orig_h", message)
        self.assertIn("id.resp_h", message)


class ParseRowTests(unittest.TestCase):
    def test_all_fields_are_mapped(self):
        parsed = parse_conn_log(log_text([row(ts="1700000000.5", duration="1.25", orig_bytes="100", resp_bytes="200")]))
        flow = parsed.flows[0]
        self.assertEqual(flow.index, 0)
        self.assertEqual(flow.ts, 1700000000.5)
        self.assertEqual(flow.uid, "C1")
        self.assertEqual(flow.orig_h, "10.0.0.1")
        self.assertEqual(flow.orig_port, 50000)
        self.assertEqual(flow.resp_h, "10.0.0.2")
        self.assertEqual(flow.resp_port, 443)
        self.assertEqual(flow.proto, "tcp")
        self.assertEqual(flow.service, "ssl")
        self.assertEqual(flow.duration, 1.25)
        self.assertEqual(flow.orig_bytes, 100)
        self.assertEqual(flow.resp_bytes, 200)
        self.assertEqual(flow.conn_state, "SF")
        self.assertEqual(flow.history, "ShADadFf")

    def test_columns_are_mapped_by_name_when_reordered(self):
        fields = (
            "id.resp_h", "id.orig_h", "id.resp_p", "proto", "id.orig_p",
            "service", "ts", "uid", "duration", "orig_bytes", "resp_bytes",
            "conn_state", "history",
        )
        values = (
            "203.0.113.9", "10.1.2.3", "8443", "TCP", "51000",
            "ssl", "1700000100.25", "Cxyz", "3.5", "111", "222",
            "SF", "ShADadFf",
        )
        parsed = parse_conn_log(log_text([values], fields=fields))
        flow = parsed.flows[0]
        self.assertEqual(flow.orig_h, "10.1.2.3")
        self.assertEqual(flow.resp_h, "203.0.113.9")
        self.assertEqual(flow.orig_port, 51000)
        self.assertEqual(flow.resp_port, 8443)
        self.assertEqual(flow.proto, "tcp")
        self.assertEqual(flow.service, "ssl")
        self.assertEqual(flow.ts, 1700000100.25)
        self.assertEqual(flow.uid, "Cxyz")
        self.assertEqual(flow.duration, 3.5)
        self.assertEqual(flow.orig_bytes, 111)
        self.assertEqual(flow.resp_bytes, 222)
        self.assertEqual(parsed.fields, fields)

    def test_minimal_columns_only(self):
        parsed = parse_conn_log("#fields\tid.orig_h\tid.resp_h\n10.0.0.1\t10.0.0.2\n")
        flow = parsed.flows[0]
        self.assertEqual(flow.orig_h, "10.0.0.1")
        self.assertEqual(flow.resp_h, "10.0.0.2")
        self.assertIsNone(flow.ts)
        self.assertEqual(flow.uid, "")
        self.assertIsNone(flow.orig_port)
        self.assertIsNone(flow.resp_port)
        self.assertEqual(flow.proto, "")
        self.assertEqual(flow.service, "")
        self.assertIsNone(flow.duration)
        self.assertIsNone(flow.orig_bytes)
        self.assertIsNone(flow.resp_bytes)
        self.assertEqual(flow.conn_state, "")
        self.assertEqual(flow.history, "")

    def test_dash_becomes_none_for_numbers(self):
        parsed = parse_conn_log(log_text([row(ts="-", duration="-", orig_bytes="-", resp_bytes="-", orig_p="-", resp_p="-")]))
        flow = parsed.flows[0]
        self.assertIsNone(flow.ts)
        self.assertIsNone(flow.duration)
        self.assertIsNone(flow.orig_bytes)
        self.assertIsNone(flow.resp_bytes)
        self.assertIsNone(flow.orig_port)
        self.assertIsNone(flow.resp_port)

    def test_empty_marker_becomes_none_for_numbers(self):
        parsed = parse_conn_log(log_text([row(duration="(empty)", orig_bytes="(empty)")]))
        self.assertIsNone(parsed.flows[0].duration)
        self.assertIsNone(parsed.flows[0].orig_bytes)

    def test_empty_marker_in_service_becomes_empty_string(self):
        parsed = parse_conn_log(log_text([row(service="(empty)")]))
        self.assertEqual(parsed.flows[0].service, "")

    def test_dash_in_service_and_history_becomes_empty(self):
        parsed = parse_conn_log(log_text([row(service="-", history="-")]))
        self.assertEqual(parsed.flows[0].service, "")
        self.assertEqual(parsed.flows[0].history, "")

    def test_invalid_numbers_become_none(self):
        parsed = parse_conn_log(log_text([row(orig_bytes="banana", duration="nope", resp_p="sixty")]))
        flow = parsed.flows[0]
        self.assertIsNone(flow.orig_bytes)
        self.assertIsNone(flow.duration)
        self.assertIsNone(flow.resp_port)

    def test_integer_valued_floats_parse_as_int(self):
        parsed = parse_conn_log(log_text([row(orig_bytes="100.0", resp_bytes="250.00", resp_p="443.0")]))
        flow = parsed.flows[0]
        self.assertEqual(flow.orig_bytes, 100)
        self.assertEqual(flow.resp_bytes, 250)
        self.assertEqual(flow.resp_port, 443)

    def test_fractional_counts_become_none(self):
        parsed = parse_conn_log(log_text([row(orig_bytes="100.5", resp_p="443.7")]))
        flow = parsed.flows[0]
        self.assertIsNone(flow.orig_bytes)
        self.assertIsNone(flow.resp_port)

    def test_crlf_line_endings(self):
        text = "#fields\tid.orig_h\tid.resp_h\r\n10.0.0.1\t10.0.0.2\r\n"
        parsed = parse_conn_log(text)
        self.assertEqual(len(parsed.flows), 1)
        self.assertEqual(parsed.flows[0].resp_h, "10.0.0.2")

    def test_indexes_are_sequential(self):
        parsed = parse_conn_log(log_text([row(), row(), row()]))
        self.assertEqual([flow.index for flow in parsed.flows], [0, 1, 2])

    def test_proto_lowercase_and_conn_state_uppercase(self):
        parsed = parse_conn_log(log_text([row(proto="TCP", conn_state="s0")]))
        flow = parsed.flows[0]
        self.assertEqual(flow.proto, "tcp")
        self.assertEqual(flow.conn_state, "S0")

    def test_unknown_columns_are_ignored(self):
        fields = BASE_FIELDS + ("extra_field",)
        record = row()
        record["extra_field"] = "ignored"
        parsed = parse_conn_log(log_text([record], fields=fields))
        self.assertEqual(parsed.flows[0].service, "ssl")
        self.assertEqual(parsed.fields[-1], "extra_field")


class ParseErrorTests(unittest.TestCase):
    def test_too_many_columns_raises_with_line_number(self):
        text = "#fields\tid.orig_h\tid.resp_h\n10.0.0.1\t10.0.0.2\textra\n"
        with self.assertRaises(FlowError) as ctx:
            parse_conn_log(text, "sample.log")
        message = str(ctx.exception)
        self.assertIn("sample.log: line 2: expected 2 columns, got 3", message)

    def test_too_few_columns_raises(self):
        text = "#fields\tid.orig_h\tid.resp_h\tts\tuid\na\tb\t1.0\tC1\n10.0.0.1\t10.0.0.2\t1.0\n"
        with self.assertRaises(FlowError) as ctx:
            parse_conn_log(text)
        self.assertIn("line 3: expected 4 columns, got 3", str(ctx.exception))

    def test_default_label_in_error_message(self):
        with self.assertRaises(FlowError) as ctx:
            parse_conn_log("10.0.0.1\t10.0.0.2\n")
        self.assertTrue(str(ctx.exception).startswith("conn.log: line 1"))


class LoadFileTests(unittest.TestCase):
    def test_loads_example_files(self):
        normal = load_conn_log(ROOT / "examples" / "normal.log")
        portscan = load_conn_log(ROOT / "examples" / "portscan.log")
        beacon = load_conn_log(ROOT / "examples" / "beacon-exfil.log")
        self.assertEqual(len(normal.flows), 10)
        self.assertEqual(len(portscan.flows), 22)
        self.assertEqual(len(beacon.flows), 13)

    def test_label_uses_path(self):
        path = (ROOT / "examples" / "normal.log").as_posix()
        parsed = load_conn_log(path)
        self.assertEqual(parsed.fields[0], "ts")
        self.assertEqual(parsed.flows[0].orig_h, "10.0.0.12")

    def test_missing_file_raises(self):
        with self.assertRaises(FlowError) as ctx:
            load_conn_log(ROOT / "examples" / "does-not-exist.log")
        self.assertIn("no such file or directory", str(ctx.exception))

    def test_directory_raises(self):
        with self.assertRaises(FlowError) as ctx:
            load_conn_log(ROOT / "examples")
        self.assertIn("is a directory", str(ctx.exception))

    def test_non_utf8_file_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.log"
            path.write_bytes(b"\xff\xfe#fields\tid.orig_h\tid.resp_h\n")
            with self.assertRaises(FlowError) as ctx:
                load_conn_log(path)
            self.assertIn("not valid UTF-8", str(ctx.exception))

    def test_empty_file_raises_missing_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.log"
            path.write_text("", encoding="utf-8")
            with self.assertRaises(FlowError) as ctx:
                load_conn_log(path)
            self.assertIn("missing #fields header", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
