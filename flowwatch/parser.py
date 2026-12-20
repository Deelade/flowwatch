"""Zeek conn.log TSV parser.

Zeek conn.log files are tab separated. Header lines start with ``#``;
the ``#fields`` line lists the column names in order. This parser maps
columns by name so any column order works, accepts ``-`` (unset) and
``(empty)`` values, and tolerates extra metadata lines.
"""

from __future__ import annotations

from pathlib import Path

from .models import Flow, FlowError, ParsedLog

REQUIRED_FIELDS = ("id.orig_h", "id.resp_h")
UNSET_VALUES = {"", "-", "(empty)"}


def _parse_fields(line: str, label: str) -> tuple[str, ...]:
    body = line[len("#fields") :]
    if "\t" in body:
        names = [name.strip() for name in body.split("\t") if name.strip()]
    else:
        names = body.split()
    if not names:
        raise FlowError(f"{label}: empty #fields header")
    return tuple(names)


def _float_or_none(value: str) -> float | None:
    if value is None or value.strip() in UNSET_VALUES:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _int_or_none(value: str) -> int | None:
    if value is None or value.strip() in UNSET_VALUES:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            number = float(value)
        except (TypeError, ValueError):
            return None
        return int(number) if number.is_integer() else None


def _text(record: dict[str, str], name: str) -> str:
    value = record.get(name, "")
    if value is None or value.strip() in UNSET_VALUES:
        return ""
    return value.strip()


def _build_flow(record: dict[str, str], index: int) -> Flow:
    return Flow(
        index=index,
        ts=_float_or_none(record.get("ts", "")),
        uid=_text(record, "uid"),
        orig_h=_text(record, "id.orig_h"),
        orig_port=_int_or_none(record.get("id.orig_p", "")),
        resp_h=_text(record, "id.resp_h"),
        resp_port=_int_or_none(record.get("id.resp_p", "")),
        proto=_text(record, "proto").lower(),
        service=_text(record, "service"),
        duration=_float_or_none(record.get("duration", "")),
        orig_bytes=_int_or_none(record.get("orig_bytes", "")),
        resp_bytes=_int_or_none(record.get("resp_bytes", "")),
        conn_state=_text(record, "conn_state").upper(),
        history=_text(record, "history"),
    )


def parse_conn_log(text: str, label: str = "conn.log") -> ParsedLog:
    """Parse Zeek conn.log text into a ParsedLog.

    Raises FlowError when the header is missing, a required column is
    absent, or a data row does not match the column count.
    """
    fields: tuple[str, ...] | None = None
    flows: list[Flow] = []

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        if line.startswith("#"):
            if line.startswith("#fields"):
                fields = _parse_fields(line, label)
                missing = [name for name in REQUIRED_FIELDS if name not in fields]
                if missing:
                    raise FlowError(
                        f"{label}: #fields is missing required column(s): "
                        f"{', '.join(missing)}"
                    )
            continue
        if fields is None:
            raise FlowError(f"{label}: line {lineno}: data row before #fields header")
        columns = line.split("\t")
        if len(columns) != len(fields):
            raise FlowError(
                f"{label}: line {lineno}: expected {len(fields)} columns, "
                f"got {len(columns)}"
            )
        record = dict(zip(fields, columns))
        flows.append(_build_flow(record, len(flows)))

    if fields is None:
        raise FlowError(f"{label}: missing #fields header")
    return ParsedLog(fields=fields, flows=tuple(flows))


def load_conn_log(path: str | Path) -> ParsedLog:
    """Read and parse one conn.log file from disk."""
    log_path = Path(path)
    if not log_path.exists():
        raise FlowError(f"{log_path}: no such file or directory")
    if log_path.is_dir():
        raise FlowError(f"{log_path}: is a directory, not a conn.log file")
    try:
        text = log_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise FlowError(f"{log_path}: file is not valid UTF-8 text") from exc
    except OSError as exc:
        raise FlowError(f"{log_path}: cannot read file: {exc.strerror or exc}") from exc
    return parse_conn_log(text, log_path.as_posix())
