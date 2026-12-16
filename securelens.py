"""Generate an offline authentication review dashboard or a machine-readable summary."""
import argparse
import gzip
import io
import ipaddress
import json
import os
import re
import webbrowser
import zlib
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SAMPLE = ROOT / "examples" / "demo.log"
MAX_DECOMPRESSED_BYTES = 100 * 1024 * 1024
PATTERN = re.compile(
    r"^(\S+)\s+(\S+)\s+sshd(?:-session)?(?:\[\d+\])?: "
    r"(Failed|Accepted) (?:password|publickey|keyboard-interactive(?:/pam)?|gssapi-with-mic) "
    r"for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+) port \d+\b"
)


MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
CLASSIC = re.compile(r"^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}:\d{2}:\d{2}) (.*)$")
ALLOWED_WINDOWS_LOGON_TYPES = frozenset({2, 3, 7, 8, 10, 11, 12, 13})
WINDOWS_SYSTEM_ACCOUNTS = frozenset({
    "SYSTEM",
    "LOCAL SERVICE",
    "NETWORK SERVICE",
    "ANONYMOUS LOGON",
})
WINDOWS_VIRTUAL_ACCOUNT = re.compile(r"^(?:DWM|UMFD)-\d+$")


def _parse_windows_logon_type(value):
    """Return an integer LogonType when valid, or None otherwise."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.isascii() and text.isdigit():
            return int(text)
    return None


def _is_windows_system_account(user):
    """Identify built-in Windows service, virtual, and machine accounts."""
    leaf = user.strip().rsplit("\\", 1)[-1].upper()
    return (
        leaf in WINDOWS_SYSTEM_ACCOUNTS
        or leaf.endswith("$")
        or bool(WINDOWS_VIRTUAL_ACCOUNT.fullmatch(leaf))
    )


class _BoundedGzipReader(io.RawIOBase):
    """Stream gzip data while enforcing a strict uncompressed byte ceiling."""

    def __init__(self, gz, max_bytes):
        self._gz = gz
        self._max_bytes = max_bytes
        self._seen = 0

    def readable(self):
        return True

    def readinto(self, buffer):
        limit = min(len(buffer), self._max_bytes - self._seen + 1)
        try:
            chunk = self._gz.read(limit)
        except (gzip.BadGzipFile, EOFError, zlib.error):
            raise ValueError("Invalid gzip file. Check that the archive is complete.") from None
        if not chunk:
            return 0
        self._seen += len(chunk)
        if self._seen > self._max_bytes:
            raise ValueError("Decompressed log exceeds size limit. Analyze a smaller extract.")
        buffer[:len(chunk)] = chunk
        return len(chunk)


def read_log(path, *, max_bytes=MAX_DECOMPRESSED_BYTES):
    """Stream local text or .gz logs, never silently merging identities with replacement characters."""
    with Path(path).open("rb") as raw:
        is_gzip = raw.peek(2)[:2] == b"\x1f\x8b"
        if is_gzip:
            gz = gzip.GzipFile(fileobj=raw, mode="rb")
        else:
            gz = None
        try:
            source = io.BufferedReader(_BoundedGzipReader(gz, max_bytes)) if gz else raw
            encoding = "utf-16" if source.peek(2)[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
            nonempty = False
            with io.TextIOWrapper(source, encoding=encoding) as stream:
                try:
                    for line in stream:
                        if "\0" in line:
                            raise ValueError("Null characters found. Export text as UTF-8 or UTF-16 with BOM.")
                        nonempty = nonempty or bool(line.strip())
                        yield line
                except UnicodeDecodeError:
                    raise ValueError("Invalid text. Use UTF-8 or UTF-16 with BOM.") from None
            if not nonempty:
                raise ValueError("Empty file. Choose a log containing events.")
        finally:
            if gz is not None:
                gz.close()


def normalize(line, year, offset):
    """Supply the missing year and UTC offset only for traditional syslog."""
    match = CLASSIC.match(line)
    if not match or match[1] not in MONTHS:
        return line
    month = MONTHS.index(match[1]) + 1
    return f"{year:04}-{month:02}-{int(match[2]):02}T{match[3]}{offset} {match[4]}"


class Diagnostics:
    """Optional UI-only counters, never part of a saved report."""

    def __init__(self):
        self.skips = {}
        self.matches = {}

    def skip(self, reason, number):
        count, lines = self.skips.get(reason, (0, []))
        if count < 10:
            lines.append(number)
        self.skips[reason] = count + 1, lines

    def summary(self, report):
        valid = report["accepted"] + report["failed"]
        total = valid + report["skipped"]
        if not total:
            return "Empty file. No events to review."
        percent = round(valid * 100 / total)
        label = "<100" if percent == 100 and valid < total else str(percent)
        if valid and not percent:
            label = "<1"
        return f"Coverage: {valid} / {total} ({label}%)"

    def details(self, report):
        parts = [self.summary(report)]
        for reason, (count, lines) in self.skips.items():
            parts.append(f"{reason}: {count} · Lines " + ", ".join(map(str, lines)))
        if self.skips:
            parts.append("Up to 10 line numbers per reason. Review omitted lines locally.")
        return "\n".join(parts)


def parse_event(line, year=None, offset=None, *, diagnostics=None, number=None):
    """Read an OpenSSH event or a normalized Windows Security JSON record."""
    def skip(reason):
        if diagnostics is not None:
            diagnostics.skip(reason, number)
        return None

    if not line.strip():
        return skip("Blank line")
    if line.lstrip().startswith("{"):
        try:
            item = json.loads(line)
            if not isinstance(item, dict):
                return skip("Unsupported event")
            event_id = str(item.get("EventID"))
            if event_id not in ("4624", "4625"):
                return skip("Unsupported event")
            data = [item.get(field) for field in
                    ("TimeCreated", "Computer", "TargetUserName", "IpAddress")]
            if not all(isinstance(v, str) and v.strip() and len(v) <= 512 for v in data):
                return skip("Missing or invalid fields")
            if "LogonType" in item and item["LogonType"] is not None:
                logon_type = _parse_windows_logon_type(item["LogonType"])
                if logon_type is None:
                    return skip("Missing or invalid fields")
                if logon_type not in ALLOWED_WINDOWS_LOGON_TYPES:
                    return skip("Local or service Windows event")
            stamp, host, user, address = data
            if _is_windows_system_account(user):
                return skip("Local or service Windows event")
            return stamp, host, "Accepted" if event_id == "4624" else "Failed", user, address
        except (ValueError, RecursionError):
            return skip("Invalid JSON")
    if year is not None:
        line = normalize(line, year, offset)
    match = PATTERN.match(line)
    if match:
        return match.groups()
    if year is None and CLASSIC.match(line):
        return skip("Classic syslog needs year and UTC offset")
    return skip("Unsupported format or event")


def analyze(lines, threshold=5, window=300, *, year=None, offset=None, diagnostics=None):
    """Count one alert per host and source, using an inclusive sliding window."""
    if diagnostics is not None:
        diagnostics.skips.clear()
        diagnostics.matches.clear()
    if threshold < 1 or window < 1:
        raise ValueError("Threshold and window must be positive")
    if (year is None) != (offset is None):
        raise ValueError("Provide both --year and --offset for classic syslog")
    if year is not None and not (
        1 <= year <= 9999 and re.fullmatch(r"[+-](?:[01]\d|2[0-3]):[0-5]\d", offset)
    ):
        raise ValueError("Invalid year or UTC offset (example: --year 2026 --offset=+01:00)")
    groups = defaultdict(list)
    skipped = failed = accepted = 0
    for number, line in enumerate(lines, 1):
        is_windows = line.lstrip().startswith("{")
        event = parse_event(line, year, offset, diagnostics=diagnostics, number=number)
        if not event:
            skipped += 1
            continue
        stamp, host, status, user, address = event
        try:
            reason = "Invalid timestamp or missing timezone"
            # fromisoformat silently carries invalid offset minutes into hours.
            if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                                r"(?:\.[0-9]+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", stamp):
                raise ValueError
            moment = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            if moment.tzinfo is None:
                raise ValueError
            moment = moment.astimezone(timezone.utc)
            reason = "Invalid IP address"
            if "%" in address:
                raise ValueError
            addr = ipaddress.ip_address(address)
            resolved = getattr(addr, "ipv4_mapped", None) or addr
            if is_windows and (resolved.is_loopback or resolved.is_unspecified):
                reason = "Local or service Windows event"
                raise ValueError
            ip = str(resolved)
        except (ValueError, OverflowError):
            if diagnostics is not None:
                diagnostics.skip(reason, number)
            skipped += 1
            continue
        success = status == "Accepted"
        accepted += int(success)
        failed += int(not success)
        groups[host, ip].append((moment, number, success, user))

    rows = []
    for (host, ip), events in groups.items():
        recent = deque()
        peak = 0
        first = follow = None
        for moment, number, success, user in sorted(events):
            while recent and (moment - recent[0][0]).total_seconds() > window:
                recent.popleft()
            if success:
                if len(recent) >= threshold and not follow:
                    if diagnostics is not None and user != "-":
                        diagnostics.matches[number] = sum(name == user for _, _, name in recent)
                    follow = dict(line=number, user=user, time=moment.isoformat(),
                                  evidence=[n for _, n, _ in recent])
                continue
            recent.append((moment, number, user))
            peak = max(peak, len(recent))
            if len(recent) >= threshold and not first:
                first = dict(line=number, time=moment.isoformat(),
                             evidence=[n for _, n, _ in recent])
        rows.append(dict(host=host, ip=ip, peak=peak, first=first, follow=follow,
                         count=len(events)))
    rows.sort(key=lambda r: (bool(r["follow"]), r["peak"]), reverse=True)
    return dict(failed=failed, accepted=accepted, skipped=skipped, rows=rows,
                threshold=threshold, window=window)


def redact(result):
    """Replace source identifiers consistently within one report."""
    labels = defaultdict(dict)

    def label(kind, value):
        lookup = labels[kind]
        return lookup.setdefault(value, f"{kind}-{len(lookup) + 1}")

    for row in result["rows"]:
        row["ip"] = label("source", row["ip"])
        row["host"] = label("host", row["host"])
        if row["follow"]:
            row["follow"]["user"] = label("account", row["follow"]["user"])
    return result


def render_csv(rows):
    """Serialize summary rows to CSV while neutralizing spreadsheet formula prefixes."""
    def cell(value):
        text = str(value)
        if re.match(r"^[\s\x00-\x1f]*[=+@-]", text):
            text = "'" + text
        return '"' + text.replace('"', '""') + '"'

    header = "source,host,events,peak_failures,first_alert_utc,login_after_failures_utc,login_line"
    lines = [header]
    for row in rows:
        first_time = row["first"]["time"] if row["first"] else ""
        follow_time = row["follow"]["time"] if row["follow"] else ""
        follow_line = row["follow"]["line"] if row["follow"] else ""
        fields = (row["ip"], row["host"], row["count"], row["peak"],
                  first_time, follow_time, follow_line)
        lines.append(",".join(cell(field) for field in fields))
    return "\r\n".join(lines) + "\r\n"


def render(result):
    data = json.dumps(result, ensure_ascii=True).replace("<", r"\u003c")
    return (ROOT / "dashboard.html").read_text(encoding="utf8").replace("__REPORT__", data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", nargs="?", type=Path, default=SAMPLE)
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window", type=int, default=300, help="seconds")
    parser.add_argument("--year", type=int, help="year for classic syslog")
    parser.add_argument("--offset", help="fixed UTC offset, e.g. --offset=-05:00")
    parser.add_argument("--redact", action="store_true", help="replace IPs, hosts and logins")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--csv", action="store_true", help="export source summary as CSV")
    parser.add_argument("--open", action="store_true", help="open HTML in browser")
    parser.add_argument("-o", type=Path, help="new output file")
    args = parser.parse_args()
    if min(args.threshold, args.window) < 1 or (args.json and args.csv) or ((args.json or args.csv) and args.open):
        parser.error("Use positive limits, choose one format, and only open HTML")
    try:
        result = analyze(read_log(args.log), args.threshold, args.window,
                             year=args.year, offset=args.offset)
        if args.redact:
            redact(result)
        if not result["rows"]:
            import sys
            print("No supported authentication events. Check the format and time settings.", file=sys.stderr)
        if args.json and not args.o:
            print(json.dumps(result, indent=2))
            return
        if args.csv and not args.o:
            print(render_csv(result["rows"]), end="")
            return
        output = args.o or Path("report.html")
        content = (json.dumps(result, indent=2) if args.json else
                   "\ufeff" + render_csv(result["rows"]) if args.csv else render(result))
        with open(output, "x", encoding="utf8",
                  opener=lambda path, flags: os.open(path, flags, 0o600)) as file:
            file.write(content)
        print(output.resolve())
        if args.open:
            webbrowser.open(output.resolve().as_uri())
    except FileExistsError:
        parser.error("Output already exists. Choose a new path with -o.")
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
