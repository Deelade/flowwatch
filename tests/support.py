"""Shared helpers for the flowwatch test suite."""

from flowwatch.engine import analyze_text

BASE_FIELDS = (
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "service",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "conn_state",
    "history",
)


def row(
    orig="10.0.0.1",
    resp="10.0.0.2",
    orig_p="50000",
    resp_p="443",
    proto="tcp",
    service="ssl",
    duration="1.0",
    orig_bytes="100",
    resp_bytes="200",
    conn_state="SF",
    ts="1700000000.0",
    history="ShADadFf",
    uid="C1",
):
    """Build one conn.log record dict with the standard column names."""
    return {
        "ts": ts,
        "uid": uid,
        "id.orig_h": orig,
        "id.orig_p": orig_p,
        "id.resp_h": resp,
        "id.resp_p": resp_p,
        "proto": proto,
        "service": service,
        "duration": duration,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "conn_state": conn_state,
        "history": history,
    }


def log_text(rows, fields=BASE_FIELDS, header=True):
    """Render row dicts (or tuples) as conn.log text with a #fields header."""
    lines = []
    if header:
        lines.append("#separator \\x09")
        lines.append("#fields\t" + "\t".join(fields))
    for record in rows:
        if isinstance(record, dict):
            values = [str(record.get(name, "-")) for name in fields]
        else:
            values = [str(value) for value in record]
        lines.append("\t".join(values))
    return "\n".join(lines) + "\n"


def analyze(rows, fields=BASE_FIELDS, label="test.log"):
    """Analyze a list of row dicts and return the AnalysisResult."""
    return analyze_text(log_text(rows, fields=fields), label)


def ids(findings):
    """Return rule IDs of findings in order."""
    return [finding.rule_id for finding in findings]


def by_rule(rows, rule_id):
    """Return findings for one rule ID from the given rows."""
    return [f for f in analyze(rows).findings if f.rule_id == rule_id]
