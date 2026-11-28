import unittest
from seclog_lite.cli import analyze

def line(second, action='Failed password', ip='192.0.2.1'):
    return f'Nov 28 10:00:{second:02d} host sshd[1]: {action} for demo from {ip} port 1234 ssh2'

class DetectionTests(unittest.TestCase):
    def test_threshold(self):
        self.assertEqual(len(analyze([line(i) for i in range(5)], year=2026)), 1)
    def test_below_threshold(self):
        self.assertEqual(analyze([line(i) for i in range(4)]), [])
    def test_success(self):
        self.assertEqual(analyze([line(i) for i in range(5)]+[line(6,'Accepted password')])[-1]['severity'], 'high')
    def test_window(self):
        self.assertEqual(analyze([line(i*10) for i in range(5)], window=2), [])
    def test_invalid(self):
        self.assertEqual(analyze([line(i,ip='bad') for i in range(5)]), [])
    def test_separate_ips(self):
        self.assertEqual(analyze([line(i,ip=f'192.0.2.{i+1}') for i in range(5)]), [])
