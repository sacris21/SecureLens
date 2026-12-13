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
