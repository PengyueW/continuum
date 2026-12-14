import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from macscan import network  # noqa: E402

LSOF = (
    "COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
    "curl     4242 me     5u  IPv4 0x1      0t0  TCP 10.0.0.5:51234->185.106.120.206:443 (ESTABLISHED)\n"
    "curl     4243 me     5u  IPv4 0x2      0t0  TCP 10.0.0.5:51235->free-news.org:443 (ESTABLISHED)\n"
    "curl     4244 me     5u  IPv6 0x3      0t0  TCP [::1]:51236->[::1]:443 (ESTABLISHED)\n"
)


class RemoteHostTests(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(network._remote_host("10.0.0.5:1->1.2.3.4:443"), "1.2.3.4")

    def test_ipv6(self):
        self.assertEqual(network._remote_host("[::1]:1->[2001:db8::1]:443"), "2001:db8::1")

    def test_hostname(self):
        self.assertEqual(network._remote_host("10.0.0.5:1->evil.example.com:443"), "evil.example.com")

    def test_name_column_skips_state_token(self):
        cols = LSOF.splitlines()[1].split()
        self.assertEqual(network._name_column(cols), "10.0.0.5:51234->185.106.120.206:443")


class ScanTests(unittest.TestCase):
    def test_c2_connection_is_reported_despite_state_suffix(self):
        with mock.patch.object(network.utils, "run", return_value=(0, LSOF, "")), \
             mock.patch.object(network, "_pid_paths", return_value={}):
            findings = network.scan(deep=True)
        titles = [f.title for f in findings]
        self.assertEqual(len(findings), 2, titles)
        self.assertTrue(all(f.severity == "critical" for f in findings))
        self.assertTrue(any("Pegasus" in t for t in titles))


if __name__ == "__main__":
    unittest.main()
