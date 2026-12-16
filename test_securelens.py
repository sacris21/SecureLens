import gzip
import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from securelens import analyze, read_log, redact, render, render_csv, ROOT, SAMPLE


def event(time="00:00:00Z", host="edge", ip="192.0.2.1", status="Failed"):
    return (f"2026-03-01T{time} {host} sshd[12]: {status} password "
            f"for demo from {ip} port 4250 ssh2")


class TestAnalysis(unittest.TestCase):
    def test_demo(self):
        result = analyze(SAMPLE.read_text().splitlines())
        self.assertEqual([result[k] for k in ("failed", "accepted", "skipped")], [22, 4, 1])
        self.assertEqual(sum(bool(r["first"]) for r in result["rows"]), 3)
        self.assertEqual(result["rows"][0]["follow"]["line"], 8)
        page = (ROOT / "docs/demo.html").read_text(encoding="utf8")
        embedded = page.split('id="data">', 1)[1].split("</script>", 1)[0]
        self.assertEqual(json.loads(embedded), result)
        self.assertIn("Print / Save PDF", render(result))

    def test_window_edge_and_order(self):
        events = [event("00:05:00Z"), event("01:00:00+01:00")]
        self.assertEqual(analyze(events, 2)["rows"][0]["first"]["evidence"], [2, 1])
        self.assertIsNone(analyze(events, 2, 299)["rows"][0]["first"])

    def test_separate_sources(self):
        rows = analyze([event(), event(host="other"), event(ip="192.0.2.2")], 2)["rows"]
        self.assertEqual(len(rows), 3)
        self.assertFalse(any(row["first"] for row in rows))

    def test_ipv6(self):
        events = [event(ip="2001:0db8::1"), event(ip="2001:db8::1").replace(
            "password for", "publickey for invalid user")]
        self.assertEqual(analyze(events)["rows"][0]["peak"], 2)

    def test_outside_window(self):
        result = analyze([event(), event("00:05:01Z", status="Accepted")], 1)
        self.assertIsNone(result["rows"][0]["follow"])

    def test_bad_input(self):
        bad = ["", "noise", event(ip="999.0.0.1"), event("00:00:00")]
        self.assertEqual(analyze(bad)["skipped"], 4)
        with self.assertRaises(ValueError):
            analyze([], 0)

    def test_html_escaping(self):
        payload = "</script><script>alert(1)</script>"
        self.assertNotIn(payload, render(analyze([event(host=payload)])))

    def test_cli(self):
        cmd = [sys.executable, str(ROOT / "securelens.py")]
        self.assertEqual(json.loads(subprocess.check_output(cmd + ["--json"]))["failed"], 22)
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "report.html"
            target.write_text("original")
            self.assertNotEqual(subprocess.run(cmd + ["-o", str(target)], capture_output=True).returncode, 0)
            self.assertEqual(target.read_text(), "original")


    def test_classic_dates(self):
        line = event().replace("2026-03-01T00:00:00Z", "Mar  1 00:00:00")
        self.assertEqual(analyze([line])["skipped"], 1)
        result = analyze([line], 1, year=2026, offset="+01:00")
        self.assertEqual(result["rows"][0]["first"]["time"], "2026-02-28T23:00:00+00:00")
        for kwargs in (dict(year=2026), dict(offset="-04:00"), dict(year=2026, offset="+12:61")):
            with self.assertRaises(ValueError):
                analyze([line], **kwargs)

    def test_separate_bursts(self):
        events = [event(), event("11:00:00Z"), event("11:00:01Z", status="Accepted")]
        row = analyze(events, 1)["rows"][0]
        self.assertEqual(row["first"]["evidence"], [1])
        self.assertEqual(row["follow"]["evidence"], [2])

    def test_private_report(self):
        result = redact(analyze([event(), event(status="Accepted"), event(host="elsewhere")], 1))
        self.assertEqual(result["rows"][0]["ip"], result["rows"][1]["ip"])
        for output in (json.dumps(result), render(result)):
            for name in ("edge", "elsewhere", "192.0.2.1", "demo"):
                self.assertNotIn(name, output)

    def test_random_windows(self):
        # Compare the sliding window with a full rescan of each prefix.
        rng = random.Random(211)
        for _ in range(500):
            window, threshold = rng.randint(1, 120), rng.randint(1, 8)
            data = [(rng.randrange(600), n, rng.choice(["Failed", "Accepted"]))
                    for n in range(1, rng.randint(2, 60))]
            lines = [event(f"00:{t//60:02}:{t%60:02}Z", status=status)
                     for t, _, status in data]
            row = analyze(lines, threshold, window)["rows"][0]
            ordered = sorted(data)
            peak, first, follow = 0, None, None
            for index, (t, line, status) in enumerate(ordered):
                evidence = [n for time, n, kind in ordered[:index+1]
                            if kind == "Failed" and time >= t-window]
                peak = max(peak, len(evidence))
                if len(evidence) >= threshold:
                    if status == "Failed" and first is None:
                        first = (line, evidence)
                    if status == "Accepted" and follow is None:
                        follow = (line, evidence)
            self.assertEqual(row["peak"], peak)
            for key, expected in (("first", first), ("follow", follow)):
                actual = row[key]
                self.assertEqual(actual and (actual["line"], actual["evidence"]), expected)

    def test_pam_and_gssapi_methods(self):
        lines = [
            "2026-03-01T10:00:00Z edge-01 sshd[10]: Failed keyboard-interactive/pam for invalid user ops from 192.0.2.88 port 51000 ssh2",
            "2026-03-01T10:00:05Z edge-01 sshd[11]: Failed keyboard-interactive for ops from 192.0.2.88 port 51001 ssh2",
            "2026-03-01T10:00:09Z edge-01 sshd[12]: Accepted gssapi-with-mic for ops from 192.0.2.88 port 51002 ssh2",
        ]
        report = redact(analyze(lines, 2, 300))
        self.assertEqual((report["failed"], report["accepted"], report["skipped"]), (2, 1, 0))
        self.assertEqual(report["rows"][0]["follow"]["line"], 3)
        for secret in ("ops", "edge-01", "192.0.2.88"):
            self.assertNotIn(secret, render_csv(report["rows"]))

    def test_gzip_logs_and_decompression_limit(self):
        sample_bytes = SAMPLE.read_bytes()
        with tempfile.TemporaryDirectory() as folder:
            gz_path = Path(folder) / "auth.log.1.gz"
            gz_path.write_bytes(gzip.compress(sample_bytes))
            self.assertEqual(analyze(read_log(gz_path)), analyze(SAMPLE.read_text().splitlines()))

            utf16_gz = Path(folder) / "win.jsonl.gz"
            utf16_gz.write_bytes(gzip.compress(("\ufeff" + (ROOT / "windows.jsonl").read_text()).encode("utf-16-le")))
            self.assertEqual(analyze(read_log(utf16_gz), 2)["rows"][0]["follow"]["line"], 3)

            with self.assertRaises(ValueError):
                list(read_log(gz_path, max_bytes=32))

            corrupt_gz = Path(folder) / "broken.gz"
            corrupt_gz.write_bytes(b"\x1f\x8b\x08\x00truncated")
            with self.assertRaises(ValueError):
                list(read_log(corrupt_gz))

    def test_csv_cli_and_formula_neutralization(self):
        rows = [dict(ip="192.0.2.1", host="=1+1", count=2, peak=2,
                     first=dict(time="2026-03-01T00:00:00+00:00", line=1, evidence=[1, 2]),
                     follow=None)]
        csv_text = render_csv(rows)
        self.assertIn("\"'=1+1\"", csv_text)
        cmd = [sys.executable, str(ROOT / "securelens.py"), "--redact", "--csv"]
        out = subprocess.check_output(cmd, text=True)
        self.assertIn("source-1", out)
        self.assertNotIn("192.0.2.11", out)
        self.assertNotIn("edge-01", out)
        with tempfile.TemporaryDirectory() as folder:
            csv_file = Path(folder) / "out.csv"
            subprocess.check_call(cmd + ["-o", str(csv_file)], stdout=subprocess.DEVNULL)
            saved = csv_file.read_text(encoding="utf-8-sig")
            self.assertEqual(saved.replace("\r\n", "\n"), out.replace("\r\n", "\n"))
        self.assertNotEqual(
            subprocess.run([sys.executable, str(ROOT / "securelens.py"), "--json", "--csv"],
                           capture_output=True).returncode, 0)



class DesktopStartup(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux display check")
    def test_no_display(self):
        import os
        env = dict(os.environ, DISPLAY="", WAYLAND_DISPLAY="")
        run = subprocess.run([sys.executable, str(ROOT / "desktop.py")],
                             env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 2)
        self.assertIn("securelens-cli", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_desktop_assets(self):
        run = subprocess.run([sys.executable, str(ROOT / "desktop.py"), "--check-data"],
                             capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_desktop_i18n(self):
        run = subprocess.run([sys.executable, str(ROOT / "desktop.py"), "--check-i18n"],
                             capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stderr)


class CsvBytes(unittest.TestCase):
    def test_csv_has_one_line_ending_per_record(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "summary.csv"
            cmd = [sys.executable, str(ROOT / "securelens.py"), "--csv", "--redact"]
            stdout = subprocess.check_output(cmd)
            subprocess.check_call(cmd + ["-o", str(path)], stdout=subprocess.DEVNULL)
            self.assertEqual(path.read_bytes(), b"\xef\xbb\xbf" + stdout)
            self.assertEqual(stdout.count(b"\r\n"), 8)
            self.assertNotIn(b"\r\r", stdout)


if __name__ == "__main__":
    unittest.main()
