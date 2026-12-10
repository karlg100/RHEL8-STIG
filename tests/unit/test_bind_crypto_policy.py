"""The filter must identify BIND statements, not example text or quoted braces."""
import importlib.util
from pathlib import Path
import unittest

from ansible.errors import AnsibleFilterError

SPEC = importlib.util.spec_from_file_location(
    "bind_crypto_policy", Path(__file__).resolve().parents[2] / "filter_plugins/bind_crypto_policy.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
INCLUDE = 'include "/etc/crypto-policies/back-ends/bind.config";'


class BindCryptoPolicyTests(unittest.TestCase):
    def test_adds_to_active_options_and_preserves_comments(self):
        comment = "/* options { " + INCLUDE + " }; */\n"
        original = comment + 'options { directory "quoted { braces }"; listen-on { 127.0.0.1; }; };\n'
        result = MODULE.bind_crypto_policy(original)
        self.assertTrue(result.startswith(comment + "options {\n    " + INCLUDE))
        self.assertEqual(MODULE.bind_crypto_policy(result), result)
        self.assertIn('directory "quoted { braces }";', result)

    def test_preserves_existing_inline_include(self):
        original = "options { " + INCLUDE + " recursion no; };"
        self.assertEqual(MODULE.bind_crypto_policy(original), original)

    def test_ignores_line_comments_and_quoted_include_text(self):
        original = '// options { };\n# ' + INCLUDE + '\noptions { hostname "include"; };'
        result = MODULE.bind_crypto_policy(original)
        self.assertIn('options {\n    ' + INCLUDE, result)
        self.assertEqual(MODULE.bind_crypto_policy(result), result)

    def test_zone_name_is_not_an_options_statement(self):
        original = 'zone options { type master; file "zone"; }; options {};'
        self.assertEqual(MODULE.bind_crypto_policy(original), original[:-3] + '{\n    ' + INCLUDE + '};')

    def test_refuses_missing_ambiguous_or_malformed_blocks(self):
        for text in ["include \"elsewhere.conf\";", "options {}; options {};", "options {", 'options { hostname "unterminated;', "/* unterminated"]:
            with self.subTest(text=text), self.assertRaises(AnsibleFilterError):
                MODULE.bind_crypto_policy(text)


if __name__ == "__main__":
    unittest.main()
