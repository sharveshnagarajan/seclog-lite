import json
import subprocess
import sys
import unittest
from seclog_lite.engine import analyze_extended


def event(stamp, user="demo"):
    return f"{stamp} host sshd[1]: Failed password for {user} from 192.0.2.1 port 1234"


class NewFeatures(unittest.TestCase):
    def test_iso_utc(self):
        alerts = analyze_extended([event(f"2026-11-28T10:00:0{i}Z") for i in range(5)])
        self.assertEqual(alerts[0]["timestamp"], "2026-11-28T10:00:04")

    def test_offset_normalization(self):
        alerts = analyze_extended([event("2026-11-28T10:00:00Z"), event("2026-11-28T15:30:01+05:30")], threshold=2)
        self.assertEqual(len(alerts), 1)

    def test_bad_dates(self):
        self.assertEqual(analyze_extended([event("2026-99-28T10:00:00Z"), "garbage"], threshold=1), [])

    def test_expiring_distinct_accounts(self):
        lines = [event("2026-11-28T10:00:00Z", "a"), event("2026-11-28T10:00:01Z", "b"), event("2026-11-28T10:00:10Z", "c"), event("2026-11-28T10:00:11Z", "d")]
        self.assertEqual(analyze_extended(lines, window=2, spray_threshold=3), [])

    def test_stdin_json(self):
        result = subprocess.run([sys.executable, "-m", "seclog_lite.cli", "-", "--format", "json"], input="\n".join(event(f"2026-11-28T10:00:0{i}Z") for i in range(5)), text=True, capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout)[0]["count"], 5)

    def test_cli_invalid_threshold(self):
        result = subprocess.run([sys.executable, "-m", "seclog_lite.cli", "-", "--threshold", "0"], input="", text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)

    def test_large_input(self):
        alerts = analyze_extended([event("2026-11-28T10:00:00Z", f"user{i}") for i in range(10000)])
        self.assertEqual(len(alerts), 1)
