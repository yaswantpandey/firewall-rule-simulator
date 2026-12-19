import json
import unittest
from pathlib import Path

import main as firewall


class ProjectTests(unittest.TestCase):
    def test_12_rules(self):
        rules = json.loads(Path(__file__).with_name("rules.json").read_text())
        self.assertEqual(firewall.decide(rules, "192.0.2.5", "tcp", 443)["action"], "deny")
        self.assertEqual(firewall.decide(rules, "192.0.2.6", "tcp", 443)["action"], "allow")
        self.assertEqual(firewall.decide(rules, "::1", "udp", 53)["rule"], "default")
