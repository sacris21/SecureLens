# SecureLens

Review SSH authentication logs offline. Find repeated failures, check whether a login succeeded soon afterwards, and jump back to the original line numbers. Python 3.11+ with no third-party packages.

![Synthetic sample with three flagged sources, 22 failures, four successes and one skipped line](docs/overview.svg)

## Try it in under a minute

Download and extract the project. Open **docs/demo.html** in a browser with JavaScript enabled. Choose **Success after failures** and expand **192.0.2.11**. Lines 1–5 triggered the alert and line 8 records an accepted login. All sample events are synthetic.

To generate a fresh report, open a terminal in the project directory.

**macOS and Linux**

```sh
python3 securelens.py --open
```

**Windows PowerShell**

```powershell
py -3 securelens.py --open
```

The default input is [examples/demo.log](examples/demo.log). The command creates report.html. Use a new output name for each run. Existing files are protected against overwriting.

## Analyze your own file

Replace the sample path below with a local log you are authorized to review. On Windows substitute `py -3` for `python3`.

```sh
python3 securelens.py examples/demo.log --threshold 3 --window 120 -o review.html --open
python3 securelens.py examples/demo.log --json -o summary.json
```

Omit `-o` with `--json` to print the summary to standard output. Reports can include addresses, hostnames and account names. Keep them private.

## Supported input

Use UTF-8 text with one event per line and an ISO timestamp with a UTC offset or Z.

```text
2026-03-01T10:00:00Z edge-01 sshd[100]: Failed password for demo from 192.0.2.11 port 4242 ssh2
```

The parser recognizes Failed and Accepted messages for password and publickey authentication from sshd or sshd-session, including IPv6. Unrelated messages, malformed entries and traditional syslog dates without explicit settings count as skipped. Check this count before interpreting a quiet report.

### Traditional syslog and privacy

For lines beginning with a date such as **Mar  1 10:00:00**, give both the year and the UTC offset that applied on the source machine. Split files that cross a year boundary or daylight saving change. Dates with their own time zone keep it.

    python3 securelens.py auth.log --year 2026 --offset=+01:00 --redact -o local.html

The optional **--redact** flag replaces hosts, IP addresses and usernames with consistent labels in HTML or JSON. Times, line numbers and counts remain visible. Review reports before sharing. A warning on standard error means no supported events were found.

## How to read an alert

- A source is a host and IP address pair. Events are ordered by UTC timestamp and then by line number.
- The default threshold is five failures in any 300-second window, including both endpoints. Peak is the largest failure count in a window.
- Each source gets one row. The first alert lists the triggering lines. A success is highlighted when the preceding window still contains enough failures. Its own evidence list shows exactly which failures were in that window, even if the first alert happened hours earlier.
- Shared addresses and different accounts can produce the same pattern. Check the original logs before drawing conclusions. SecureLens does not block connections or monitor live traffic.

Processing holds events in memory. Start with a small log extract. The HTML report runs locally without a server or external assets.

## Development

Run `python3 -m unittest -v` from the project directory. GitHub Actions is configured for Python 3.11 and 3.13 on Linux, Windows and macOS. For parser changes, include a synthetic input and the expected result. If the template changes, regenerate the example with `python3 securelens.py -o new-demo.html`, inspect it and replace docs/demo.html.

Please keep real logs and personal information out of issues and pull requests.

[MIT license](LICENSE)
