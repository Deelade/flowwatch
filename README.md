# flowwatch

Analyzer for Zeek `conn.log` flow logs: traffic summary plus 12 detection rules
for scans, beaconing, exfiltration and risky services.

Python 3, standard library only, offline. Columns are mapped by name, so any
column order works.

## Quick start

```bash
python -m flowwatch analyze examples/normal.log
python -m flowwatch analyze examples/portscan.log --format json
python -m flowwatch analyze examples/beacon-exfil.log --min-severity medium
python -m flowwatch rules
```

Exit codes: `0` = no findings at or above `--min-severity` (default `high`),
`1` = findings at or above the threshold, `2` = usage or input error.

## Example output

`examples/normal.log` (clean traffic, exit 0):

```
flowwatch 1.0.0: analyzed examples/normal.log, 10 flows, 71.0 KB, 0 findings (critical 0, high 0, medium 0, low 0)

Summary
  Sources: 5 | Destinations: 5 | Time span: 12 s
  Bytes: 71.0 KB total (sent 11.9 KB, received 59.1 KB)
  Protocols: tcp 8, udp 2
  Services: ssl 6, dns 2, ssh 2
  Top talkers: 10.0.0.19 (17.5 KB, 2 flows), 10.0.0.14 (17.5 KB, 2 flows), 10.0.0.12 (16.2 KB, 3 flows), 10.0.0.16 (15.0 KB, 2 flows), 10.0.0.18 (4.8 KB, 1 flow)
  Top destination ports: 443 (6), 22 (2), 53 (2)

No findings.
```

`examples/portscan.log` (exit 1):

```
flowwatch 1.0.0: analyzed examples/portscan.log, 22 flows, 10.0 KB, 1 finding (critical 0, high 1, medium 0, low 0)

Summary
  Sources: 2 | Destinations: 3 | Time span: 101 s
  Bytes: 10.0 KB total (sent 2.5 KB, received 7.6 KB)
  Protocols: tcp 21, udp 1
  Services: dns 1, ssl 1
  Top talkers: 10.0.0.12 (8.8 KB, 2 flows), 10.0.0.9 (1.2 KB, 20 flows)
  Top destination ports: 53 (1), 443 (1), 1001 (1), 1002 (1), 1003 (1)

[HIGH] FLW-001 Possible port scan - examples/portscan.log (flows 0, 1, 2, 3, 4, 5, ... 20 total)
  Source 10.0.0.9 contacted 20 distinct destination ports (threshold 15).
  Evidence: source=10.0.0.9; distinct_ports=20; threshold=15
  Fix: Confirm the source is an authorized scanner. Block the source or restrict access to the contacted services if it is not.
```

`examples/beacon-exfil.log` (exit 1, 7 findings):

```
flowwatch 1.0.0: analyzed examples/beacon-exfil.log, 13 flows, 12.5 MB, 7 findings (critical 1, high 3, medium 3, low 0)

Summary
  Sources: 3 | Destinations: 4 | Time span: 102 s
  Bytes: 12.5 MB total (sent 12.5 MB, received 16.5 KB)
  Protocols: tcp 13
  Services: ssl 11, http 1, telnet 1
  Top talkers: 10.0.0.15 (12.5 MB, 10 flows), 10.0.0.12 (7.5 KB, 2 flows), 10.0.0.18 (460 B, 1 flow)
  Top destination ports: 443 (11), 23 (1), 80 (1)

[CRITICAL] FLW-005 Possible data exfiltration - examples/beacon-exfil.log (flows 0, 1, 2, 3, 4, 5, ... 10 total)
  Source 10.0.0.15 sent 12,500,000 bytes and received 10,000 bytes (threshold 1,000,000 bytes and ratio 10:1).
  Evidence: source=10.0.0.15; orig_bytes=12500000; resp_bytes=10000; ratio=1250.0; threshold_bytes=1000000; threshold_ratio=10
  Fix: Treat the host as suspicious. Identify the data, block the destination and start the incident process.

[HIGH] FLW-003 Possible beaconing - examples/beacon-exfil.log (flows 0, 1, 2, 3, 4, 5, ... 10 total)
  Source 10.0.0.15 made 10 connections to 203.0.113.50:443 with low duration spread (0.015, threshold 0.25).
  Evidence: source=10.0.0.15; destination=203.0.113.50; port=443; connections=10; min_duration=12.0; max_duration=12.18; mean_duration=12.09; spread=0.015
  Fix: Inspect the destination and the process on the source host. Add the indicator to the block list if it is not approved software.

[HIGH] FLW-004 Large outbound transfer - examples/beacon-exfil.log (flows 0, 1, 2, 3, 4, 5, ... 10 total)
  Source 10.0.0.15 sent 12,500,000 bytes in 10 flows (threshold 10,000,000).
  Evidence: source=10.0.0.15; orig_bytes=12500000; flows=10; threshold=10000000
  Fix: Confirm the transfer was expected. Check the destination and the files or data involved.

[HIGH] FLW-010 Sensitive service port contacted - examples/beacon-exfil.log (flow 12)
  Destination 10.0.0.25:23 (telnet) appeared in 1 flow(s).
  Evidence: host=10.0.0.25; port=23; service=telnet; flows=1
  Fix: Confirm the service should be reachable from this network. Limit access with firewall rules and require encryption.

[MEDIUM] FLW-006 Long-lived connection - examples/beacon-exfil.log (flow 10)
  Flow from 10.0.0.12 to 93.184.216.34:443 lasted 4200 seconds (threshold 3600).
  Evidence: source=10.0.0.12; destination=93.184.216.34; port=443; service=ssl; duration=4200.0
  Fix: Check the service and the session content. Long sessions can be remote access or command-and-control.

[MEDIUM] FLW-007 Cleartext protocol observed - examples/beacon-exfil.log (flow 11)
  Flow 11 from 10.0.0.12 to 10.0.0.7:80 used cleartext service http.
  Evidence: source=10.0.0.12; destination=10.0.0.7; port=80; service=http; cleartext=http
  Fix: Replace the cleartext protocol with an encrypted one and block the legacy port or service.

[MEDIUM] FLW-007 Cleartext protocol observed - examples/beacon-exfil.log (flow 12)
  Flow 12 from 10.0.0.18 to 10.0.0.25:23 used cleartext service telnet.
  Evidence: source=10.0.0.18; destination=10.0.0.25; port=23; service=telnet; cleartext=telnet
  Fix: Replace the cleartext protocol with an encrypted one and block the legacy port or service.
```

## Input format

Any Zeek `conn.log` TSV works. Lines starting with `#` are metadata and are
ignored except `#fields`, which lists column names. Parsing details:

- Columns are looked up by name (`id.orig_h`, `id.resp_h`, `id.orig_p`,
  `id.resp_p`, `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`,
  `conn_state`, `history`, `ts`, `uid`). Extra columns are ignored and missing
  optional columns become empty values.
- Only `id.orig_h` and `id.resp_h` are required. Missing required columns, a
  missing `#fields` header, or a row with the wrong column count stops the run
  with exit code 2.
- `-` (unset) and `(empty)` become empty values; numeric fields that cannot be
  parsed become empty. Numeric fields where the value is missing count as zero
  in byte sums and are skipped in duration checks.
- `proto` is lowercased and `conn_state` is uppercased before matching.

## Detection rules

| Rule | Severity | Name | Trigger |
| --- | --- | --- | --- |
| FLW-001 | high | Possible port scan | One source contacts 15 or more distinct destination ports |
| FLW-002 | medium | Possible host sweep | One source makes unanswered attempts (S0 or REJ) to 15 or more distinct hosts |
| FLW-003 | high | Possible beaconing | 8 or more connections from one source to the same destination host and port, with duration spread of 0.25 or less |
| FLW-004 | high | Large outbound transfer | One source sends 10,000,000 bytes or more |
| FLW-005 | critical | Possible data exfiltration | One source sends at least 1,000,000 bytes and at least 10 times more than it received |
| FLW-006 | medium | Long-lived connection | One connection lasts more than 3600 seconds |
| FLW-007 | medium | Cleartext protocol observed | Flow service contains http, telnet, ftp, pop3 or imap |
| FLW-008 | medium | Rejected-connection flood | One source has 20 or more flows with conn_state REJ |
| FLW-009 | low | Many destinations from one source | One source contacts 20 or more distinct destination hosts |
| FLW-010 | high | Sensitive service port contacted | Destination port is one of 21, 23, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200 or 27017 |
| FLW-011 | medium | ICMP sweep | One source sends ICMP to 10 or more distinct hosts |
| FLW-012 | low | Single host dominates traffic | At least 50 flows in the log and one source generated 80% or more of them |

`python -m flowwatch rules` prints every rule with its description and fix.

### Thresholds and definitions

All thresholds are constants at the top of `flowwatch/rules.py`:

- `PORT_SCAN_MIN_PORTS = 15`
- `HOST_SWEEP_MIN_HOSTS = 15`
- `BEACON_MIN_CONNECTIONS = 8`, `BEACON_MAX_SPREAD = 0.25`
- `LARGE_TRANSFER_BYTES = 10_000_000`
- `EXFIL_MIN_BYTES = 1_000_000`, `EXFIL_RATIO = 10`
- `LONG_CONNECTION_SECONDS = 3600`
- `REJECTED_FLOOD_MIN = 20`
- `MANY_DESTINATIONS_MIN = 20`
- `ICMP_SWEEP_MIN_HOSTS = 10`
- `CONCENTRATION_MIN_FLOWS = 50`, `CONCENTRATION_SHARE = 0.8`

Definitions used by the rules:

- **Beacon duration spread**: `(max_duration - min_duration) / max(mean_duration, 0.001)`
  over flows with a duration, grouped by `(id.orig_h, id.resp_h, id.resp_p)`.
  Smaller means more regular timing.
- **Byte totals**: `orig_bytes` and `resp_bytes` are summed per `id.orig_h`;
  missing values count as zero. A source with zero received bytes has
  `ratio: null` in the evidence.
- **Top talkers**: source hosts ranked by `orig_bytes + resp_bytes` (all flows),
  top 5.
- **Top destination ports**: `id.resp_p` counts, top 5.
- **Bytes in text output** use decimal units: 1 KB = 1,000 bytes, 1 MB = 1,000,000 bytes.

## JSON report

`--format json` prints one object. Full report from
`python -m flowwatch analyze examples/portscan.log --format json`:

```json
{
  "tool": "flowwatch",
  "version": "1.0.0",
  "file": "examples/portscan.log",
  "fields": [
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
    "history"
  ],
  "summary": {
    "flows": 22,
    "total_bytes": 10044,
    "orig_bytes": 2464,
    "resp_bytes": 7580,
    "unique_sources": 2,
    "unique_destinations": 3,
    "time_span_seconds": 101.0,
    "protocols": {
      "tcp": 21,
      "udp": 1
    },
    "services": {
      "dns": 1,
      "ssl": 1
    },
    "top_talkers": [
      {
        "host": "10.0.0.12",
        "bytes": 8844,
        "flows": 2
      },
      {
        "host": "10.0.0.9",
        "bytes": 1200,
        "flows": 20
      }
    ],
    "top_destination_ports": [
      {
        "port": 53,
        "flows": 1
      },
      {
        "port": 443,
        "flows": 1
      },
      {
        "port": 1001,
        "flows": 1
      },
      {
        "port": 1002,
        "flows": 1
      },
      {
        "port": 1003,
        "flows": 1
      }
    ],
    "findings": {
      "total": 1,
      "critical": 0,
      "high": 1,
      "medium": 0,
      "low": 0
    }
  },
  "findings": [
    {
      "rule_id": "FLW-001",
      "severity": "high",
      "file": "examples/portscan.log",
      "title": "Possible port scan",
      "detail": "Source 10.0.0.9 contacted 20 distinct destination ports (threshold 15).",
      "remediation": "Confirm the source is an authorized scanner. Block the source or restrict access to the contacted services if it is not.",
      "evidence": {
        "source": "10.0.0.9",
        "distinct_ports": 20,
        "threshold": 15
      },
      "flow_indexes": [
        0,
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
        9,
        10,
        11,
        12,
        13,
        14,
        15,
        16,
        17,
        18,
        19
      ]
    }
  ]
}
```

Findings are sorted by severity (critical, high, medium, low), then rule ID,
then first flow index.

## Tests

```bash
python -m unittest discover -s tests -v
```

176 tests on Python 3.12.3, all passing. The suite covers header and column
handling, reordered and minimal headers, unset and empty markers, malformed
rows, every rule at and around its threshold, sorting, both output formats,
the CLI exit codes, file errors and the three bundled examples. The GitHub
Actions workflow runs the same tests plus demo commands on Python 3.10, 3.11
and 3.12.

## Limitations

- Reads Zeek `conn.log` TSV only. It does not parse pcap, `dns.log`, `http.log`
  or Windows event logs.
- Rules run over the whole file; there is no per-host baseline or time-window
  comparison. A busy log can produce many findings for one busy host.
- Beaconing is a duration-spread heuristic. Regular traffic such as health
  checks or NTP can match it.
- Byte and duration sums ignore missing values, so partial logs can undercount.
- Thresholds are fixed constants; there are no per-rule overrides or ignore
  lists.
- Log text is treated only as data. Nothing in a log changes the tool's behavior.

## License

MIT. See [LICENSE](LICENSE).
