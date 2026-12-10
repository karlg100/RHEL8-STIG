"""Regression coverage for bounded forwarding migration and shared trust."""
import importlib.util
from pathlib import Path
import unittest

_spec = importlib.util.spec_from_file_location("rsyslog_remote", Path(__file__).parents[2] / "filter_plugins/rsyslog_remote.py")
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)
prepare = _module.prepare_remote_config


class RemoteConfigTests(unittest.TestCase):
    def test_port_migration_preserves_other_destinations(self):
        result = prepare("*.* @logs.example.test:514\n*.* @other.example.test:514\nauth.* @logs.example.test:514\n", "logs.example.test")
        self.assertNotIn("*.* @logs.example.test", result["content"])
        self.assertIn("*.* @other.example.test:514", result["content"])
        self.assertIn("auth.* @logs.example.test:514", result["content"])

    def test_existing_modern_and_legacy_trust(self):
        for text in ['global(\n workDirectory="/var/lib/rsyslog"\n defaultNetstreamDriverCAFile="/etc/ca.pem"\n)\n', '$DefaultNetstreamDriverCAFile /etc/ca.pem\n']:
            result = prepare(text, "logs.example.test", "/etc/ca.pem", True)
            self.assertTrue(result["has_ca"])
            self.assertEqual(result["content"], text.rstrip())

    def test_conflicting_trust_is_not_replaced(self):
        with self.assertRaises(_module.AnsibleFilterError):
            prepare('global(defaultNetstreamDriverCAFile="/etc/site-ca.pem")\n', "logs.example.test", "/etc/new-ca.pem", True)

    def test_included_trust_is_checked_without_inlining_it(self):
        main = 'include(file="/etc/rsyslog.d/site.conf")\n*.* /var/log/messages\n'
        expanded = '# BEGIN CONFIG: /etc/rsyslog.d/site.conf\nglobal(defaultNetstreamDriverCAFile="/etc/site-ca.pem")\n'
        result = prepare(main, "logs.example.test", "/etc/site-ca.pem", True, expanded)
        self.assertTrue(result["has_ca"])
        self.assertEqual(result["content"], main.rstrip())
        with self.assertRaises(_module.AnsibleFilterError):
            prepare(main, "logs.example.test", "/etc/new-ca.pem", True, expanded)

    def test_comments_and_quoted_content_are_not_settings(self):
        result = prepare('# $DefaultNetstreamDriverCAFile /etc/other.pem\n/* global(defaultNetstreamDriverCAFile="/etc/other.pem") */\ntemplate(name="fixture" type="string" string="global(defaultNetstreamDriverCAFile=foo)")\n', "logs.example.test", "/etc/ca.pem", True)
        self.assertFalse(result["has_ca"])

    def test_managed_block_is_replaced_once(self):
        text = '# BEGIN ANSIBLE RHEL8 STIG REMOTE LOGGING\nglobal(defaultNetstreamDriverCAFile="/etc/old.pem")\n# END ANSIBLE RHEL8 STIG REMOTE LOGGING\n*.* /var/log/messages\n'
        result = prepare(text, "logs.example.test", "/etc/new.pem", True)
        self.assertEqual(result["content"], '*.* /var/log/messages')
        self.assertFalse(result["has_ca"])


if __name__ == "__main__":
    unittest.main()
