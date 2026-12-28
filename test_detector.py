"""Run with: python -m unittest"""
import unittest

from detector import find_alerts, parse_line


def failed(clock, ip="203.0.113.9", user="root"):
    return f"Dec 10 {clock} host sshd[1]: Failed password for {user} from {ip} port 22 ssh2"


class DetectorTests(unittest.TestCase):
    def test_five_failures_in_five_minutes_alerts(self):
        self.assertEqual(len(find_alerts([failed(f"12:0{m}:00") for m in range(5)])), 1)

    def test_four_failures_do_not_alert(self):
        self.assertEqual(find_alerts([failed(f"12:0{m}:00") for m in range(4)]), [])

    def test_slow_failures_do_not_alert(self):
        self.assertEqual(find_alerts([failed(f"12:{m}:00") for m in range(10, 60, 5)]), [])

    def test_repeated_message_is_counted_in_full(self):
        line = ("Dec 10 07:13:56 host sshd[1]: message repeated 5 times: "
                "[ Failed password for root from 203.0.113.9 port 22 ssh2]")
        self.assertEqual(parse_line(line)[4], 5)

    def test_username_cannot_fake_the_ip(self):
        line = failed("12:00:00", user="x from 8.8.8.8 port 1 ssh2")
        self.assertEqual(parse_line(line)[3], "203.0.113.9")

    def test_login_after_failures_is_high(self):
        with open("logs/made_up_test.log", encoding="utf-8") as log:
            alerts = find_alerts(log)
        # bob mistyped once and then logged in, so only the attacker is reported.
        self.assertEqual([a["ip"] for a in alerts], ["203.0.113.50"])
        self.assertEqual(alerts[0]["severity"], "High")
        self.assertEqual(alerts[0]["login_after_failures"], "alice")


if __name__ == "__main__":
    unittest.main()
