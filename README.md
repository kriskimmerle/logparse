# logparse

**Structured Log Analyzer** — parse, filter, and analyze logs in any common format. Like `jq` for log files.

Zero dependencies. Pure Python (stdlib only). Single file.

## Why?

Developers grep through logs manually. `tail | grep ERROR` gets you started but gives you nothing:
no timestamps, no frequency analysis, no field filtering, no structure.

lnav is great but heavy (C++, TUI). GoAccess is web-server-specific. Existing Python log tools have dependencies.

**logparse** auto-detects your log format, parses every line into structured fields, and gives you filtering, frequency analysis, and multiple output formats — all in one zero-dependency Python file.

## Install

```bash
# Just download it
curl -o logparse.py https://raw.githubusercontent.com/kriskimmerle/logparse/main/logparse.py
chmod +x logparse.py

# Or clone
git clone https://github.com/kriskimmerle/logparse.git
cd logparse
```

Requires Python 3.7+.

## Supported Formats

| Format | Auto-detected | Example |
|--------|--------------|---------|
| **Apache/nginx** (Combined & Common) | ✅ | `192.168.1.1 - - [15/Jan/2024:10:23:45 +0000] "GET / HTTP/1.1" 200 5234` |
| **Syslog** (RFC 3164) | ✅ | `Jan 15 10:23:45 hostname sshd[1234]: message` |
| **JSON Lines** | ✅ | `{"timestamp": "2024-01-15T10:23:45Z", "level": "error", "message": "..."}` |
| **Python logging** | ✅ | `2024-01-15 10:23:45,123 - module - ERROR - message` |
| **Generic timestamped** | ✅ | `2024-01-15T10:23:45 ERROR something happened` |

All formats are auto-detected. Use `--format` to force a specific one.

## Quick Start

```bash
# Summarize any log file
logparse access.log

# Filter by level
logparse -l ERROR app.log

# Pattern search (regex)
logparse --grep "timeout|failed" syslog.log

# Top IPs and status codes
logparse --top ip,status access.log

# Time filtering
logparse --after "2024-01-15" --before "2024-01-16" app.log
logparse --after 1h app.log          # Last hour (relative)

# JSON output for automation
logparse -o json -s access.log

# CSV for spreadsheets
logparse -o csv access.log > report.csv

# Count matching entries
logparse -c -l ERROR app.log

# Multiple files
logparse access.log error.log app.log

# Stdin
cat app.log | logparse -
kubectl logs pod-name | logparse -

# Follow mode (like tail -f with parsing)
logparse --follow /var/log/app.log
```

## Usage

```
logparse [OPTIONS] [FILES...]

Format:
  -f, --format FORMAT    Force log format (apache/syslog/jsonl/python/generic)
  --list-formats         List supported formats and exit

Filtering:
  -l, --level LEVEL      Minimum log level (TRACE/DEBUG/INFO/WARNING/ERROR/CRITICAL)
  --after TIME           Show entries after this time (YYYY-MM-DD, ISO 8601, or relative: 1h/30m/2d)
  --before TIME          Show entries before this time
  -g, --grep PATTERN     Filter entries matching regex (repeatable)
  --grep-v PATTERN       Exclude entries matching regex (repeatable)
  --field KEY=VALUE      Filter by field value (repeatable)

Analysis:
  --top FIELDS           Frequency analysis for fields (comma-separated: ip,status,path)
  -n, --top-n N          Number of top entries to show (default: 10)
  -s, --summary          Show summary only (no individual entries)
  --stats                Show request rate statistics

Output:
  -o, --output FORMAT    Output format: text (default), json, csv, raw
  --no-color             Disable colored output
  --show-line            Show line numbers
  --show-file            Show file names (auto-enabled for multiple files)
  -c, --count            Only show count of matching entries

Modes:
  --follow               Follow file (like tail -f) with live parsing
  --head N               Show only first N entries
  --tail N               Show only last N entries
```

## Examples

### Summarize an Apache access log

```bash
$ logparse access.log --summary

═══ Log Summary ═══

  Lines:    15 total, 15 parsed, 0 unparsed
  Formats:  Apache/nginx (Combined/Common) (15)
  Time:     2024-01-15T10:23:45+00:00 → 2024-01-15T10:26:45+00:00
  Span:     3m

  Level Distribution:
       ERROR       2  ( 13.3%)  ██████
     WARNING       3  ( 20.0%)  ██████████
        INFO      10  ( 66.7%)  █████████████████████████████████
```

### Find top IPs and error codes

```bash
$ logparse --top ip,status -s access.log

  Top ip:
         4  192.168.1.1
         4  10.0.0.5
         2  192.168.1.2
         2  10.0.0.10

  Top status:
         9  200
         2  404
         1  500
         1  502
```

### Filter errors from a Python app log

```bash
$ logparse -l ERROR app.log

2024-01-15 10:24:30    ERROR File upload failed: disk full at /var/uploads
2024-01-15 10:26:00    ERROR Upstream server timeout: gateway returned 502
2024-01-15 10:26:00 CRITICAL Circuit breaker OPEN for upstream: 3 consecutive failures
```

### Analyze JSON Lines (structured logging)

```bash
$ logparse events.jsonl --top service -s

  Top service:
         5  api-gateway
         2  proxy
         1  user-service
         1  upload-service
```

### Export to CSV

```bash
$ logparse -o csv access.log > report.csv
# Opens in any spreadsheet with columns: timestamp, level, ip, method, path, status, ...
```

### CI/CD: Count errors in last hour

```bash
ERROR_COUNT=$(logparse -c -l ERROR --after 1h /var/log/app.log)
if [ "$ERROR_COUNT" -gt 10 ]; then
  echo "ALERT: $ERROR_COUNT errors in the last hour"
fi
```

### Pipe from kubectl / docker

```bash
kubectl logs -f my-pod | logparse --follow -l WARNING
docker logs my-container 2>&1 | logparse -s --top level
```

## Field Names

Fields available for `--top` and `--field` depend on the log format:

| Format | Fields |
|--------|--------|
| Apache/nginx | `ip`, `user`, `method`, `path`, `protocol`, `status`, `size`, `referer`, `user_agent` |
| Syslog | `hostname`, `program`, `pid`, `message` |
| JSON Lines | Any key in the JSON object |
| Python logging | `module`, `level`, `message` |
| Generic | `level`, `message` |

All formats support `_level` for the normalized level (TRACE/DEBUG/INFO/WARNING/ERROR/CRITICAL).

## Comparison

| Feature | logparse | grep | lnav | GoAccess |
|---------|----------|------|------|----------|
| Zero dependencies | ✅ | ✅ | ❌ (C++) | ❌ (C) |
| Auto-detect format | ✅ | ❌ | ✅ | ❌ |
| Multiple formats | ✅ | N/A | ✅ | ❌ (web only) |
| Level filtering | ✅ | manual | ✅ | ❌ |
| Frequency analysis | ✅ | manual | ✅ | ✅ |
| JSON output | ✅ | ❌ | ❌ | ✅ |
| CSV output | ✅ | ❌ | ❌ | ✅ |
| Stdin support | ✅ | ✅ | ❌ | ✅ |
| Follow mode | ✅ | ❌ | ✅ | ✅ |
| Single file | ✅ | N/A | ❌ | ❌ |
| Python | ✅ | N/A | ❌ | ❌ |

## License

MIT
