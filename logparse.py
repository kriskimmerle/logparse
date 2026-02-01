#!/usr/bin/env python3
"""logparse — Structured Log Analyzer

Parse, filter, and analyze logs in any common format.
Auto-detects Apache/nginx, syslog, JSON Lines, Python logging, and generic timestamped logs.
Zero dependencies (stdlib only).

Usage:
    logparse access.log                    # Auto-detect format, show summary
    logparse --format apache access.log    # Force format
    logparse -l ERROR app.log              # Filter by level
    logparse --after "2024-01-15" app.log  # Filter by time
    logparse --top ip,status access.log    # Frequency analysis
    logparse --grep "timeout" *.log        # Pattern search across files
    logparse --output json access.log      # JSON output
    logparse --follow app.log              # Tail mode (like tail -f with parsing)
    cat app.log | logparse -               # Read from stdin
"""

__version__ = "1.0.0"

import argparse
import csv
import io
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

# ─── Log Format Definitions ─────────────────────────────────────────────────

# Apache/nginx Combined Log Format
# 127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.1" 200 2326 "http://ref" "Mozilla/..."
APACHE_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+'           # client IP
    r'(?P<ident>\S+)\s+'         # ident
    r'(?P<user>\S+)\s+'          # user
    r'\[(?P<timestamp>[^\]]+)\]\s+'  # timestamp
    r'"(?P<method>\S+)\s+'       # method
    r'(?P<path>\S+)\s+'          # path
    r'(?P<protocol>[^"]+)"\s+'   # protocol
    r'(?P<status>\d{3})\s+'      # status code
    r'(?P<size>\S+)'             # size
    r'(?:\s+"(?P<referer>[^"]*)"\s+'  # referer (optional)
    r'"(?P<user_agent>[^"]*)")?'      # user agent (optional)
)

# Apache/nginx Common Log Format (without referer/user-agent)
APACHE_COMMON_RE = re.compile(
    r'^(?P<ip>\S+)\s+'
    r'(?P<ident>\S+)\s+'
    r'(?P<user>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+'
    r'(?P<path>\S+)\s+'
    r'(?P<protocol>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\S+)'
)

# Syslog (RFC 3164)
# Jan 15 14:23:45 hostname sshd[1234]: message
SYSLOG_RE = re.compile(
    r'^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<hostname>\S+)\s+'
    r'(?P<program>[^\[:]+)'
    r'(?:\[(?P<pid>\d+)\])?:\s*'
    r'(?P<message>.*)'
)

# Python logging default format
# 2024-01-15 14:23:45,123 - module - LEVEL - message
PYTHON_LOG_RE = re.compile(
    r'^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[,\.]\d{3})\s+'
    r'[-–]\s*(?P<module>\S+)\s+'
    r'[-–]\s*(?P<level>DEBUG|INFO|WARNING|ERROR|CRITICAL)\s+'
    r'[-–]\s*(?P<message>.*)'
)

# Generic timestamped log
# 2024-01-15 14:23:45 [LEVEL] message
# 2024-01-15T14:23:45.123Z LEVEL message
GENERIC_TS_RE = re.compile(
    r'^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[,\.]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+'
    r'(?:\[?(?P<level>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|CRITICAL|FATAL|SEVERE|EMERG|ALERT)\]?\s+)?'
    r'(?P<message>.*)'
)

# Common timestamp patterns for parsing
TIMESTAMP_FORMATS = [
    # Apache/nginx format
    ("%d/%b/%Y:%H:%M:%S %z", None),
    # ISO 8601
    ("%Y-%m-%dT%H:%M:%S%z", None),
    ("%Y-%m-%dT%H:%M:%S.%f%z", None),
    ("%Y-%m-%dT%H:%M:%SZ", timezone.utc),
    ("%Y-%m-%dT%H:%M:%S.%fZ", timezone.utc),
    # Standard datetime
    ("%Y-%m-%d %H:%M:%S", None),
    ("%Y-%m-%d %H:%M:%S.%f", None),
    ("%Y-%m-%d %H:%M:%S,%f", None),
]

# Syslog month names
SYSLOG_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Log level normalization
LEVEL_ALIASES = {
    "TRACE": "TRACE",
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "NOTICE": "INFO",
    "WARN": "WARNING",
    "WARNING": "WARNING",
    "ERROR": "ERROR",
    "CRITICAL": "CRITICAL",
    "FATAL": "CRITICAL",
    "SEVERE": "ERROR",
    "EMERG": "CRITICAL",
    "ALERT": "CRITICAL",
}

LEVEL_ORDER = {"TRACE": 0, "DEBUG": 1, "INFO": 2, "WARNING": 3, "ERROR": 4, "CRITICAL": 5}

# ─── Colors ──────────────────────────────────────────────────────────────────

USE_COLOR = sys.stdout.isatty()


def color(text, code):
    if not USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def red(text): return color(text, "31")
def green(text): return color(text, "32")
def yellow(text): return color(text, "33")
def blue(text): return color(text, "34")
def cyan(text): return color(text, "36")
def bold(text): return color(text, "1")
def dim(text): return color(text, "2")


def level_color(level):
    colors = {
        "TRACE": "2",      # dim
        "DEBUG": "36",      # cyan
        "INFO": "32",       # green
        "WARNING": "33",    # yellow
        "ERROR": "31",      # red
        "CRITICAL": "1;31", # bold red
    }
    return color(level, colors.get(level, "0"))


# ─── Timestamp Parsing ───────────────────────────────────────────────────────

def parse_timestamp(ts_str):
    """Parse a timestamp string into a datetime object."""
    if not ts_str:
        return None

    ts_str = ts_str.strip()

    # Handle Python logging comma-separated milliseconds
    ts_comma = ts_str.replace(",", ".")

    for fmt, tz in TIMESTAMP_FORMATS:
        try:
            dt = datetime.strptime(ts_comma, fmt)
            if tz:
                dt = dt.replace(tzinfo=tz)
            return dt
        except ValueError:
            continue

    # Try syslog timestamp (Jan 15 14:23:45)
    try:
        parts = ts_str.split()
        if len(parts) == 3 and parts[0] in SYSLOG_MONTHS:
            month = SYSLOG_MONTHS[parts[0]]
            day = int(parts[1])
            time_parts = parts[2].split(":")
            now = datetime.now()
            dt = datetime(now.year, month, day,
                          int(time_parts[0]), int(time_parts[1]), int(time_parts[2]))
            # If the date is in the future, assume last year
            if dt > now:
                dt = dt.replace(year=now.year - 1)
            return dt
    except (ValueError, IndexError):
        pass

    return None


def parse_user_time(time_str):
    """Parse a user-provided time filter string."""
    if not time_str:
        return None

    # Try various formats
    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d",
        "%m/%d/%Y",
        "%d/%b/%Y",
    ]

    for fmt in formats:
        try:
            return datetime.strptime(time_str, fmt)
        except ValueError:
            continue

    # Try relative time (e.g., "1h", "30m", "2d")
    rel_match = re.match(r'^(\d+)([smhdw])$', time_str)
    if rel_match:
        amount = int(rel_match.group(1))
        unit = rel_match.group(2)
        multipliers = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
        from datetime import timedelta
        return datetime.now() - timedelta(seconds=amount * multipliers[unit])

    return None


# ─── Log Entry ───────────────────────────────────────────────────────────────

class LogEntry:
    """A parsed log entry."""

    __slots__ = ("raw", "timestamp", "fields", "format_name", "line_number", "file_path")

    def __init__(self, raw, timestamp=None, fields=None, format_name=None,
                 line_number=0, file_path=None):
        self.raw = raw
        self.timestamp = timestamp
        self.fields = fields or {}
        self.format_name = format_name
        self.line_number = line_number
        self.file_path = file_path

    @property
    def level(self):
        raw_level = self.fields.get("level", "")
        if raw_level:
            return LEVEL_ALIASES.get(raw_level.upper(), raw_level.upper())
        return None

    @property
    def message(self):
        return self.fields.get("message", self.raw)

    def to_dict(self):
        d = {
            "raw": self.raw,
            "format": self.format_name,
            "line": self.line_number,
        }
        if self.file_path:
            d["file"] = self.file_path
        if self.timestamp:
            d["timestamp"] = self.timestamp.isoformat()
        d["fields"] = dict(self.fields)
        if self.level:
            d["level"] = self.level
        return d


# ─── Parsers ─────────────────────────────────────────────────────────────────

def parse_apache(line):
    """Parse Apache/nginx combined or common log format."""
    m = APACHE_COMBINED_RE.match(line)
    if not m:
        m = APACHE_COMMON_RE.match(line)
    if not m:
        return None

    fields = m.groupdict()
    ts = parse_timestamp(fields.get("timestamp"))
    size = fields.get("size", "-")
    if size == "-":
        size = "0"
    fields["size"] = size

    # Determine level from status code
    status = int(fields.get("status", 200))
    if status >= 500:
        fields["level"] = "ERROR"
    elif status >= 400:
        fields["level"] = "WARNING"
    else:
        fields["level"] = "INFO"

    return LogEntry(
        raw=line, timestamp=ts, fields=fields,
        format_name="apache"
    )


def parse_syslog(line):
    """Parse syslog (RFC 3164) format."""
    m = SYSLOG_RE.match(line)
    if not m:
        return None

    fields = m.groupdict()
    ts = parse_timestamp(fields.get("timestamp"))

    # Try to extract level from message
    msg = fields.get("message", "")
    level_match = re.search(
        r'\b(EMERG|ALERT|CRIT(?:ICAL)?|ERR(?:OR)?|WARN(?:ING)?|NOTICE|INFO|DEBUG)\b',
        msg, re.IGNORECASE
    )
    if level_match:
        raw_level = level_match.group(1).upper()
        if raw_level == "ERR":
            raw_level = "ERROR"
        elif raw_level == "CRIT":
            raw_level = "CRITICAL"
        fields["level"] = LEVEL_ALIASES.get(raw_level, raw_level)

    return LogEntry(
        raw=line, timestamp=ts, fields=fields,
        format_name="syslog"
    )


def parse_jsonl(line):
    """Parse JSON Lines format."""
    line = line.strip()
    if not line.startswith("{"):
        return None

    try:
        data = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return None

    if not isinstance(data, dict):
        return None

    fields = {}
    ts = None

    # Extract timestamp from common field names
    for key in ("timestamp", "time", "ts", "@timestamp", "datetime", "date", "created"):
        if key in data:
            val = data[key]
            if isinstance(val, (int, float)):
                try:
                    ts = datetime.fromtimestamp(val)
                except (OSError, OverflowError):
                    pass
            elif isinstance(val, str):
                ts = parse_timestamp(val)
            if ts:
                break

    # Extract level from common field names
    for key in ("level", "severity", "loglevel", "log_level", "levelname"):
        if key in data:
            raw_level = str(data[key]).upper()
            fields["level"] = LEVEL_ALIASES.get(raw_level, raw_level)
            break

    # Extract message from common field names
    for key in ("message", "msg", "text", "log", "body"):
        if key in data:
            fields["message"] = str(data[key])
            break

    # Copy all fields
    for k, v in data.items():
        if k not in fields:
            fields[k] = str(v) if not isinstance(v, str) else v

    return LogEntry(
        raw=line, timestamp=ts, fields=fields,
        format_name="jsonl"
    )


def parse_python_log(line):
    """Parse Python logging default format."""
    m = PYTHON_LOG_RE.match(line)
    if not m:
        return None

    fields = m.groupdict()
    ts = parse_timestamp(fields.get("timestamp"))

    return LogEntry(
        raw=line, timestamp=ts, fields=fields,
        format_name="python"
    )


def parse_generic(line):
    """Parse generic timestamped log format."""
    m = GENERIC_TS_RE.match(line)
    if not m:
        return None

    fields = m.groupdict()
    # Clean up None values
    fields = {k: v for k, v in fields.items() if v is not None}
    ts = parse_timestamp(fields.get("timestamp"))

    if not ts:
        return None

    return LogEntry(
        raw=line, timestamp=ts, fields=fields,
        format_name="generic"
    )


# Parser registry: order matters (most specific first)
PARSERS = {
    "apache": parse_apache,
    "syslog": parse_syslog,
    "jsonl": parse_jsonl,
    "python": parse_python_log,
    "generic": parse_generic,
}

FORMAT_NAMES = {
    "apache": "Apache/nginx (Combined/Common)",
    "syslog": "Syslog (RFC 3164)",
    "jsonl": "JSON Lines",
    "python": "Python logging",
    "generic": "Generic timestamped",
}


def detect_format(lines, max_lines=20):
    """Auto-detect the log format from sample lines."""
    format_scores = Counter()

    for line in lines[:max_lines]:
        line = line.strip()
        if not line:
            continue
        for fmt_name, parser in PARSERS.items():
            entry = parser(line)
            if entry:
                format_scores[fmt_name] += 1

    if not format_scores:
        return None

    return format_scores.most_common(1)[0][0]


def parse_line(line, format_name=None):
    """Parse a single log line. Returns LogEntry or None."""
    line = line.rstrip("\n\r")
    if not line.strip():
        return None

    if format_name and format_name in PARSERS:
        return PARSERS[format_name](line)

    # Try all parsers in order
    for parser in PARSERS.values():
        entry = parser(line)
        if entry:
            return entry

    # Return raw entry if nothing matched
    return LogEntry(raw=line, format_name="raw")


# ─── Analysis ────────────────────────────────────────────────────────────────

class LogAnalyzer:
    """Collects and analyzes parsed log entries."""

    def __init__(self):
        self.entries = []
        self.counters = defaultdict(Counter)
        self.total_lines = 0
        self.parsed_lines = 0
        self.unparsed_lines = 0
        self.formats_seen = Counter()
        self.first_ts = None
        self.last_ts = None
        self.errors = []

    def add(self, entry):
        """Add a parsed entry to the analyzer."""
        self.entries.append(entry)
        self.total_lines += 1

        if entry.format_name == "raw":
            self.unparsed_lines += 1
        else:
            self.parsed_lines += 1
            self.formats_seen[entry.format_name] += 1

        # Track timestamps (normalize to naive for comparison)
        if entry.timestamp:
            ts_naive = entry.timestamp.replace(tzinfo=None)
            if self.first_ts is None or ts_naive < self.first_ts.replace(tzinfo=None):
                self.first_ts = entry.timestamp
            if self.last_ts is None or ts_naive > self.last_ts.replace(tzinfo=None):
                self.last_ts = entry.timestamp

        # Count fields
        for key, value in entry.fields.items():
            if value and value != "-":
                self.counters[key][value] += 1

        # Normalize level for counting
        if entry.level:
            self.counters["_level"][entry.level] += 1

    def time_range(self):
        """Return the time range as a string."""
        if not self.first_ts or not self.last_ts:
            return "unknown"
        # Normalize to naive for subtraction
        first = self.first_ts.replace(tzinfo=None)
        last = self.last_ts.replace(tzinfo=None)
        delta = last - first
        days = delta.days
        hours, remainder = divmod(delta.seconds, 3600)
        minutes, seconds = divmod(remainder, 60)
        parts = []
        if days:
            parts.append(f"{days}d")
        if hours:
            parts.append(f"{hours}h")
        if minutes:
            parts.append(f"{minutes}m")
        if seconds or not parts:
            parts.append(f"{seconds}s")
        return " ".join(parts)

    def top_n(self, field, n=10):
        """Return top N values for a field."""
        return self.counters[field].most_common(n)

    def summary(self):
        """Return a summary dict."""
        s = {
            "total_lines": self.total_lines,
            "parsed_lines": self.parsed_lines,
            "unparsed_lines": self.unparsed_lines,
            "formats": dict(self.formats_seen),
            "time_range": self.time_range(),
        }
        if self.first_ts:
            s["first_timestamp"] = self.first_ts.isoformat()
        if self.last_ts:
            s["last_timestamp"] = self.last_ts.isoformat()

        # Level distribution
        if self.counters["_level"]:
            s["levels"] = dict(self.counters["_level"].most_common())

        return s


# ─── Output Formatters ───────────────────────────────────────────────────────

def format_entry_text(entry, show_file=False, show_line=False):
    """Format a single entry for text output."""
    parts = []

    if show_file and entry.file_path:
        parts.append(dim(f"[{entry.file_path}]"))

    if show_line:
        parts.append(dim(f"L{entry.line_number}"))

    if entry.timestamp:
        parts.append(cyan(entry.timestamp.strftime("%Y-%m-%d %H:%M:%S")))

    if entry.level:
        parts.append(level_color(f"{entry.level:>8}"))

    if entry.format_name == "apache":
        ip = entry.fields.get("ip", "")
        method = entry.fields.get("method", "")
        path = entry.fields.get("path", "")
        status = entry.fields.get("status", "")
        size = entry.fields.get("size", "")
        status_colored = status
        if status.startswith("5"):
            status_colored = red(status)
        elif status.startswith("4"):
            status_colored = yellow(status)
        elif status.startswith("2"):
            status_colored = green(status)
        parts.append(f"{dim(ip)} {bold(method)} {path} {status_colored} {dim(size + 'B')}")
    elif entry.format_name == "syslog":
        host = entry.fields.get("hostname", "")
        prog = entry.fields.get("program", "")
        msg = entry.fields.get("message", "")
        parts.append(f"{dim(host)} {bold(prog)}: {msg}")
    else:
        msg = entry.message
        if msg != entry.raw:
            parts.append(msg)
        else:
            parts.append(entry.raw)

    return " ".join(parts)


def print_summary(analyzer, top_fields=None, top_n=10):
    """Print a human-readable summary."""
    s = analyzer.summary()

    print()
    print(bold("═══ Log Summary ═══"))
    print()

    # Basics
    print(f"  Lines:    {s['total_lines']:,} total, "
          f"{s['parsed_lines']:,} parsed, "
          f"{s['unparsed_lines']:,} unparsed")

    # Formats
    if s["formats"]:
        fmts = ", ".join(f"{FORMAT_NAMES.get(k, k)} ({v:,})" for k, v in s["formats"].items())
        print(f"  Formats:  {fmts}")

    # Time range
    if "first_timestamp" in s:
        print(f"  Time:     {s['first_timestamp']} → {s.get('last_timestamp', '?')}")
        print(f"  Span:     {s['time_range']}")

    # Levels
    if "levels" in s:
        print()
        print(bold("  Level Distribution:"))
        total = sum(s["levels"].values())
        for lvl in ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "TRACE"]:
            count = s["levels"].get(lvl, 0)
            if count:
                pct = count / total * 100
                bar_len = int(pct / 2)
                bar = "█" * bar_len
                print(f"    {level_color(f'{lvl:>8}')}  {count:>6,}  ({pct:5.1f}%)  {bar}")

    # Top N analysis
    if top_fields:
        for field in top_fields:
            items = analyzer.top_n(field, top_n)
            if items:
                print()
                print(bold(f"  Top {field}:"))
                for value, count in items:
                    # Truncate long values
                    display = value[:60] + "…" if len(value) > 60 else value
                    print(f"    {count:>6,}  {display}")

    print()


def output_json(entries=None, analyzer=None, top_fields=None, top_n=10):
    """Output JSON format."""
    result = {}

    if analyzer:
        result["summary"] = analyzer.summary()

        if top_fields:
            result["top"] = {}
            for field in top_fields:
                items = analyzer.top_n(field, top_n)
                if items:
                    result["top"][field] = [
                        {"value": v, "count": c} for v, c in items
                    ]

    if entries:
        result["entries"] = [e.to_dict() for e in entries]

    print(json.dumps(result, indent=2, default=str))


def output_csv(entries):
    """Output CSV format."""
    if not entries:
        return

    # Collect all field names
    all_fields = set()
    for e in entries:
        all_fields.update(e.fields.keys())

    fieldnames = ["timestamp", "level", "format"] + sorted(all_fields - {"timestamp", "level"})

    writer = csv.DictWriter(sys.stdout, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()

    for e in entries:
        row = dict(e.fields)
        row["timestamp"] = e.timestamp.isoformat() if e.timestamp else ""
        row["level"] = e.level or ""
        row["format"] = e.format_name
        writer.writerow(row)


# ─── File Reading ────────────────────────────────────────────────────────────

def read_lines(file_paths):
    """Read lines from files or stdin. Yields (line, file_path, line_number)."""
    if file_paths == ["-"]:
        for i, line in enumerate(sys.stdin, 1):
            yield line, "<stdin>", i
        return

    for fpath in file_paths:
        try:
            with open(fpath, "r", errors="replace") as f:
                for i, line in enumerate(f, 1):
                    yield line, fpath, i
        except (IOError, OSError) as e:
            print(f"Error reading {fpath}: {e}", file=sys.stderr)


def follow_file(file_path):
    """Follow a file (tail -f style). Yields (line, file_path, line_number)."""
    line_num = 0
    try:
        with open(file_path, "r", errors="replace") as f:
            # Seek to end
            f.seek(0, 2)
            line_num = sum(1 for _ in open(file_path, "r", errors="replace"))

            while True:
                line = f.readline()
                if line:
                    line_num += 1
                    yield line, file_path, line_num
                else:
                    try:
                        time.sleep(0.1)
                    except KeyboardInterrupt:
                        return
    except (IOError, OSError) as e:
        print(f"Error following {file_path}: {e}", file=sys.stderr)


# ─── Main ────────────────────────────────────────────────────────────────────

def build_parser():
    p = argparse.ArgumentParser(
        prog="logparse",
        description="Structured Log Analyzer — parse, filter, and analyze logs in any common format.",
        epilog="Examples:\n"
               "  logparse access.log                    Auto-detect and summarize\n"
               "  logparse -l ERROR app.log              Filter by level\n"
               "  logparse --after 2024-01-15 app.log    Filter by time\n"
               "  logparse --top ip,status access.log    Frequency analysis\n"
               "  logparse --grep timeout *.log          Pattern search\n"
               "  logparse --output json app.log         JSON output\n"
               "  logparse --follow app.log              Tail mode with parsing\n"
               "  cat app.log | logparse -               Read from stdin\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    p.add_argument("files", nargs="*", default=["-"],
                    help="Log files to parse (default: stdin)")
    p.add_argument("-V", "--version", action="version", version=f"logparse {__version__}")

    # Format options
    fmt_group = p.add_argument_group("format")
    fmt_group.add_argument("-f", "--format",
                           choices=list(PARSERS.keys()),
                           help="Force log format (default: auto-detect)")
    fmt_group.add_argument("--list-formats", action="store_true",
                           help="List supported formats and exit")

    # Filtering
    filt_group = p.add_argument_group("filtering")
    filt_group.add_argument("-l", "--level",
                            help="Minimum log level (TRACE/DEBUG/INFO/WARNING/ERROR/CRITICAL)")
    filt_group.add_argument("--after",
                            help="Show entries after this time (YYYY-MM-DD, ISO 8601, or relative: 1h, 30m, 2d)")
    filt_group.add_argument("--before",
                            help="Show entries before this time")
    filt_group.add_argument("-g", "--grep", action="append", default=[],
                            help="Filter entries matching pattern (regex, repeatable)")
    filt_group.add_argument("--grep-v", action="append", default=[],
                            help="Exclude entries matching pattern (regex, repeatable)")
    filt_group.add_argument("--field", action="append", default=[],
                            help="Filter by field value (field=value, repeatable)")

    # Analysis
    analysis_group = p.add_argument_group("analysis")
    analysis_group.add_argument("--top", default=None,
                                help="Show top N frequency for fields (comma-separated, e.g. ip,status,path)")
    analysis_group.add_argument("-n", "--top-n", type=int, default=10,
                                help="Number of top entries to show (default: 10)")
    analysis_group.add_argument("-s", "--summary", action="store_true",
                                help="Show summary only (no individual entries)")
    analysis_group.add_argument("--stats", action="store_true",
                                help="Show per-minute/hour request rate stats")

    # Output
    out_group = p.add_argument_group("output")
    out_group.add_argument("-o", "--output", choices=["text", "json", "csv", "raw"],
                           default="text", help="Output format (default: text)")
    out_group.add_argument("--no-color", action="store_true",
                           help="Disable colored output")
    out_group.add_argument("--show-line", action="store_true",
                           help="Show line numbers")
    out_group.add_argument("--show-file", action="store_true",
                           help="Show file names (useful with multiple files)")
    out_group.add_argument("-c", "--count", action="store_true",
                           help="Only show count of matching entries")

    # Modes
    mode_group = p.add_argument_group("modes")
    mode_group.add_argument("--follow", action="store_true",
                            help="Follow file (like tail -f) with live parsing")
    mode_group.add_argument("--head", type=int, default=None,
                            help="Show only first N entries")
    mode_group.add_argument("--tail", type=int, default=None,
                            help="Show only last N entries")

    return p


def matches_filters(entry, args, include_patterns, exclude_patterns,
                     field_filters, min_level, after_dt, before_dt):
    """Check if an entry matches all filters."""

    # Level filter
    if min_level is not None and entry.level:
        entry_level = LEVEL_ORDER.get(entry.level, -1)
        if entry_level < min_level:
            return False

    # Time filters (normalize to naive for comparison)
    if entry.timestamp:
        ts_naive = entry.timestamp.replace(tzinfo=None)
        if after_dt and ts_naive < after_dt:
            return False
        if before_dt and ts_naive > before_dt:
            return False

    # Grep filters
    for pattern in include_patterns:
        if not pattern.search(entry.raw):
            return False

    for pattern in exclude_patterns:
        if pattern.search(entry.raw):
            return False

    # Field filters
    for field, value in field_filters:
        entry_value = entry.fields.get(field, "")
        if entry_value != value:
            return False

    return True


def run():
    parser = build_parser()
    args = parser.parse_args()

    # List formats
    if args.list_formats:
        print(bold("Supported log formats:"))
        print()
        for key, name in FORMAT_NAMES.items():
            print(f"  {key:10s}  {name}")
        print()
        print("Use --format <name> to force a format, or omit for auto-detection.")
        return 0

    # Disable color
    global USE_COLOR
    if args.no_color:
        USE_COLOR = False

    # Compile grep patterns
    include_patterns = []
    for pat in args.grep:
        try:
            include_patterns.append(re.compile(pat, re.IGNORECASE))
        except re.error as e:
            print(f"Invalid regex '{pat}': {e}", file=sys.stderr)
            return 1

    exclude_patterns = []
    for pat in args.grep_v:
        try:
            exclude_patterns.append(re.compile(pat, re.IGNORECASE))
        except re.error as e:
            print(f"Invalid regex '{pat}': {e}", file=sys.stderr)
            return 1

    # Parse field filters
    field_filters = []
    for f in args.field:
        if "=" not in f:
            print(f"Invalid field filter '{f}' (expected field=value)", file=sys.stderr)
            return 1
        key, value = f.split("=", 1)
        field_filters.append((key, value))

    # Parse level filter
    min_level = None
    if args.level:
        level_upper = args.level.upper()
        normalized = LEVEL_ALIASES.get(level_upper, level_upper)
        if normalized not in LEVEL_ORDER:
            print(f"Unknown level '{args.level}'. Use: TRACE, DEBUG, INFO, WARNING, ERROR, CRITICAL",
                  file=sys.stderr)
            return 1
        min_level = LEVEL_ORDER[normalized]

    # Parse time filters
    after_dt = parse_user_time(args.after) if args.after else None
    before_dt = parse_user_time(args.before) if args.before else None

    if args.after and after_dt is None:
        print(f"Could not parse time '{args.after}'", file=sys.stderr)
        return 1
    if args.before and before_dt is None:
        print(f"Could not parse time '{args.before}'", file=sys.stderr)
        return 1

    # Parse top fields
    top_fields = args.top.split(",") if args.top else None

    # Determine default behavior
    show_entries = not args.summary
    show_summary = args.summary or (top_fields is not None) or args.stats

    # If no explicit mode and not just counting, default to summary + entries
    if not show_summary and not args.count and args.output == "text":
        show_summary = True

    # Follow mode
    if args.follow:
        if args.files == ["-"]:
            print("--follow requires a file path", file=sys.stderr)
            return 1

        fmt = args.format
        print(bold(f"Following {args.files[0]}... (Ctrl+C to stop)"))
        print()

        for line, fpath, lnum in follow_file(args.files[0]):
            entry = parse_line(line, fmt)
            if entry:
                entry.line_number = lnum
                entry.file_path = fpath

                if not matches_filters(entry, args, include_patterns, exclude_patterns,
                                       field_filters, min_level, after_dt, before_dt):
                    continue

                if args.output == "json":
                    print(json.dumps(entry.to_dict(), default=str))
                else:
                    print(format_entry_text(entry, show_file=args.show_file,
                                            show_line=args.show_line))
        return 0

    # Auto-detect format per file (or use forced format)
    fmt = args.format
    file_formats = {}
    if not fmt and args.files != ["-"]:
        for fpath in args.files:
            try:
                sample_lines = []
                with open(fpath, "r", errors="replace") as f:
                    for i, line in enumerate(f):
                        sample_lines.append(line)
                        if i >= 30:
                            break
                detected = detect_format(sample_lines)
                if detected:
                    file_formats[fpath] = detected
            except (IOError, OSError):
                pass

    # Parse all entries
    analyzer = LogAnalyzer()
    filtered_entries = []
    multi_file = len(args.files) > 1
    show_file = args.show_file or multi_file

    for line, fpath, lnum in read_lines(args.files):
        line_fmt = fmt or file_formats.get(fpath)
        entry = parse_line(line, line_fmt)
        if not entry:
            continue

        entry.line_number = lnum
        entry.file_path = fpath

        # Always add to analyzer for stats
        analyzer.add(entry)

        # Apply filters
        if not matches_filters(entry, args, include_patterns, exclude_patterns,
                               field_filters, min_level, after_dt, before_dt):
            continue

        filtered_entries.append(entry)

    # Handle --tail
    if args.tail:
        filtered_entries = filtered_entries[-args.tail:]

    # Handle --head
    if args.head:
        filtered_entries = filtered_entries[:args.head]

    # Count mode
    if args.count:
        print(len(filtered_entries))
        return 0

    # Build filtered analyzer for summary
    if include_patterns or exclude_patterns or field_filters or min_level is not None or after_dt or before_dt:
        # Re-analyze only filtered entries
        filtered_analyzer = LogAnalyzer()
        for e in filtered_entries:
            filtered_analyzer.add(e)
    else:
        filtered_analyzer = analyzer

    # Output
    if args.output == "json":
        output_json(
            entries=filtered_entries if show_entries else None,
            analyzer=filtered_analyzer if show_summary else None,
            top_fields=top_fields,
            top_n=args.top_n,
        )
    elif args.output == "csv":
        output_csv(filtered_entries)
    elif args.output == "raw":
        for e in filtered_entries:
            print(e.raw)
    else:
        # Text output
        if show_entries and not args.summary:
            for e in filtered_entries:
                print(format_entry_text(e, show_file=show_file,
                                        show_line=args.show_line))

        if show_summary:
            print_summary(filtered_analyzer, top_fields=top_fields, top_n=args.top_n)

        # Stats mode: per-minute/hour rates
        if args.stats and filtered_analyzer.first_ts and filtered_analyzer.last_ts:
            print(bold("  Request Rate:"))
            delta = (filtered_analyzer.last_ts - filtered_analyzer.first_ts).total_seconds()
            if delta > 0:
                rps = filtered_analyzer.parsed_lines / delta
                rpm = rps * 60
                rph = rps * 3600
                print(f"    {rps:.1f} req/sec  |  {rpm:.0f} req/min  |  {rph:.0f} req/hour")

                # Per-hour breakdown
                hourly = Counter()
                for e in filtered_entries:
                    if e.timestamp:
                        hour_key = e.timestamp.strftime("%Y-%m-%d %H:00")
                        hourly[hour_key] += 1

                if len(hourly) > 1:
                    print()
                    print(bold("  Hourly Breakdown:"))
                    for hour, count in sorted(hourly.items()):
                        bar_len = min(50, int(count / max(hourly.values()) * 50))
                        bar = "█" * bar_len
                        print(f"    {hour}  {count:>6,}  {bar}")
            print()

    return 0


if __name__ == "__main__":
    sys.exit(run())
