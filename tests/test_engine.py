import unittest
from seclog_lite.engine import analyze_extended


def log(second, user="demo", action="Failed password",
        ip="192.0.2.1", invalid=False):
    account = f"invalid user {user}" if invalid else user
    return (
        f"Nov 28 10:00:{second:02d} host sshd[1]: "
        f"{action} for {account} from {ip} port 1234 ssh2"
    )


class ExtendedTests(unittest.TestCase):

    def test_brute_force(self):
        alerts = analyze_extended([log(i) for i in range(5)])
        self.assertEqual(alerts[0]["mitre"], "T1110.001")

    def test_password_spraying(self):
        alerts = analyze_extended([
            log(i, user=f"user{i}") for i in range(5)
        ])
        self.assertIn(
            "possible_password_spraying",
            [a["rule"] for a in alerts]
        )

    def test_invalid_accounts(self):
        alerts = analyze_extended([
            log(i, user=f"user{i}", invalid=True)
            for i in range(5)
        ])
        self.assertIn(
            "invalid_account_probing",
            [a["rule"] for a in alerts]
        )

    def test_success_after_failures(self):
        lines = [log(i) for i in range(5)]
        lines.append(log(6, action="Accepted password"))
        alerts = analyze_extended(lines)
        self.assertEqual(alerts[-1]["severity"], "high")

    def test_unrelated_account_success(self):
        lines = [log(i) for i in range(5)]
        lines.append(log(
            6, user="other", action="Accepted password"
        ))
        alerts = analyze_extended(lines)
        self.assertNotIn(
            "success_after_failures",
            [a["rule"] for a in alerts]
        )

    def test_ipv6(self):
        alerts = analyze_extended([
            log(i, ip="2001:db8::1") for i in range(5)
        ])
        self.assertEqual(alerts[0]["ip"], "2001:db8::1")

    def test_expired_window(self):
        alerts = analyze_extended([
            log(i * 10) for i in range(5)
        ], window=2)
        self.assertEqual(alerts, [])

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            analyze_extended([], threshold=0)


if __name__ == "__main__":
    unittest.main()
