import json
import unittest

from securelens import ROOT, analyze, redact, render


class WindowsTests(unittest.TestCase):
    def setUp(self):
        self.lines = (ROOT / "windows.jsonl").read_text().splitlines()

    def test_normalize_mapped_address(self):
        result = analyze(self.lines, 2)
        self.assertEqual(len(result["rows"]), 1)
        self.assertEqual(result["rows"][0]["follow"]["evidence"], [1, 2])
        self.assertEqual(result["rows"][0]["ip"], "192.0.2.40")

    def test_unsupported(self):
        row = json.loads(self.lines[0])
        bad = ["{", "{}", json.dumps(dict(row, EventID=4634)),
               json.dumps(dict(row, IpAddress="-")), json.dumps(dict(row, Computer=None))]
        self.assertEqual(analyze(bad)["skipped"], len(bad))

    def test_redacted_export(self):
        result = redact(analyze(self.lines, 2))
        for value in ("learner", "lab-win", "192.0.2.40"):
            self.assertNotIn(value, render(result))

    def test_mixed_input(self):
        lines = self.lines + ["2026-03-01T10:01:05Z server sshd: Failed password for test from 192.0.2.40 port 22"]
        report = analyze(lines)
        self.assertEqual((report["failed"], report["accepted"], len(report["rows"])), (3, 1, 2))

    def test_diagnostics_and_export_parity(self):
        from securelens import Diagnostics
        d = Diagnostics()
        lines = self.lines + ["{private-data"] * 1000 + [" ", "{}", '{"EventID":4625}',
                 self.lines[0].replace("03-01", "02-30"), self.lines[0].replace("192.0.2.40", "-")]
        result = analyze(lines, 2, diagnostics=d)
        self.assertEqual(result, analyze(lines, 2))
        self.assertEqual(d.skips["Invalid JSON"], (1000, list(range(4, 14))))
        self.assertEqual(sum(v[0] for v in d.skips.values()), 1005)
        self.assertEqual(len(d.skips), 6)
        self.assertIn("<1%", d.summary(result))
        self.assertNotIn("private-data", d.details(result))
        self.assertEqual(d.matches, {3: 2})
        clean = analyze([], diagnostics=d)
        self.assertFalse(d.skips or d.matches)
        self.assertIn("Empty", d.summary(clean))
        self.assertIn("<100%", d.summary(analyze(self.lines * 100 + ["bad"])))

    def test_shared_ip_and_window(self):
        from securelens import Diagnostics
        d = Diagnostics()
        lines = self.lines.copy()
        lines[0] = lines[0].replace("learner", "Learner")
        analyze(lines, 2, 62, diagnostics=d)
        self.assertEqual(d.matches, {3: 1})
        analyze(lines, 2, 61, diagnostics=d)
        self.assertFalse(d.matches)
        lines[2] = lines[2].replace("learner", "-")
        analyze(lines, 2, 62, diagnostics=d)
        self.assertFalse(d.matches)

    def test_windows_noise_filtering_and_compatibility(self):
        from securelens import Diagnostics
        base = json.loads(self.lines[0])
        d = Diagnostics()
        kept = [
            json.dumps(dict(base, LogonType=10, TargetUserName="alice")),
            json.dumps(dict(base, LogonType="3", TargetUserName="dwm-ops")),
            json.dumps(dict(base, LogonType=None, TargetUserName="bob")),
        ]
        filtered = [
            json.dumps(dict(base, LogonType=5, IpAddress="-")),
            json.dumps(dict(base, LogonType="0", TargetUserName="SYSTEM")),
            json.dumps(dict(base, LogonType=4)),
            json.dumps(dict(base, LogonType=9)),
            json.dumps(dict(base, LogonType=3, TargetUserName="NT AUTHORITY\\SYSTEM")),
            json.dumps(dict(base, LogonType=3, TargetUserName="LOCAL SERVICE")),
            json.dumps(dict(base, LogonType=3, TargetUserName="NETWORK SERVICE")),
            json.dumps(dict(base, LogonType=3, TargetUserName="ANONYMOUS LOGON")),
            json.dumps(dict(base, LogonType=2, TargetUserName="DWM-1")),
            json.dumps(dict(base, LogonType=2, TargetUserName="UMFD-0")),
            json.dumps(dict(base, LogonType=3, TargetUserName="EDGE-HOST$")),
            json.dumps(dict(base, LogonType=3, IpAddress="127.0.0.1")),
            json.dumps(dict(base, LogonType=3, IpAddress="::1")),
            json.dumps(dict(base, LogonType=3, IpAddress="::ffff:127.0.0.1")),
            json.dumps(dict(base, LogonType=3, IpAddress="0.0.0.0")),
            json.dumps(dict(base, LogonType=3, IpAddress="::")),
        ]
        bad_fields = [
            json.dumps(dict(base, LogonType="bad")),
            json.dumps(dict(base, LogonType=True)),
            json.dumps(dict(base, LogonType="")),
        ]
        ssh_loopback = ["2026-03-01T10:00:00Z lab-ssh sshd[10]: Failed password for alice from 127.0.0.1 port 22 ssh2"]
        result = analyze(kept + filtered + bad_fields + ssh_loopback, 1, diagnostics=d)
        self.assertEqual((result["failed"], result["accepted"], result["skipped"]), (4, 0, len(filtered) + len(bad_fields)))
        self.assertEqual(d.skips["Local or service Windows event"][0], len(filtered))
        self.assertEqual(d.skips["Missing or invalid fields"][0], len(bad_fields))
        self.assertNotIn("EDGE-HOST$", d.details(result))
        self.assertNotIn("EDGE-HOST$", render(redact(result)))

    def test_desktop_version(self):
        version = next(line.split("=")[1] for line in (ROOT / "installer.iss").read_text().splitlines()
                       if line.startswith("AppVersion="))
        self.assertIn("SecureLens  ·  " + version, (ROOT / "desktop.py").read_text(encoding="utf8"))

    def test_import_encodings(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from securelens import read_log
        with TemporaryDirectory() as folder:
            path = Path(folder) / "input.log"
            sample = "\r\n".join(self.lines).replace("learner", "Señora🔒")
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                prefix = "\ufeff" if codec.startswith("utf-16") else ""
                path.write_bytes((prefix + sample).encode(codec))
                self.assertEqual(analyze(read_log(path), 2), analyze(sample.splitlines(), 2))
            for bad in (b"", b" \n", b"a\0b", b"\xff\xfeX", b"\xc3", sample.encode('utf-16-le')):
                path.write_bytes(bad)
                with self.assertRaises(ValueError):
                    analyze(read_log(path))

class TimestampTests(unittest.TestCase):
    def test_invalid_offset_is_not_normalized(self):
        line = (ROOT / "windows.jsonl").read_text().splitlines()[0]
        ssh = (ROOT / "examples/demo.log").read_text().splitlines()[0]
        for event in (line, ssh):
            for zone in ("+00:60", "-01:99", "+24:00", "Z+01:00"):
                self.assertEqual(analyze([event.replace("Z", zone)])["skipped"], 1)
            self.assertEqual(analyze([event.replace("Z", "+05:45")])["skipped"], 0)
