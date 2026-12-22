import unittest

from unitvet.unit import merge, parse_bool, parse_unit, split_words


class ParseUnitTests(unittest.TestCase):
    def test_sections_and_keys(self):
        text = """[Unit]
Description=demo
After=network.target

[Service]
User=app
ExecStart=/usr/bin/app --serve
"""
        unit = parse_unit("demo.service", text)
        self.assertEqual(unit.sections, ["Unit", "Service"])
        self.assertEqual(unit.value("Description"), "demo")
        self.assertEqual(unit.value("User", "Service"), "app")

    def test_comment_lines_are_ignored(self):
        unit = parse_unit("d.service", "# c\n; c2\n[Service]\nUser=app\n")
        self.assertEqual(unit.values("User"), ["app"])

    def test_value_is_not_treated_as_comment(self):
        unit = parse_unit("d.service", "[Service]\nEnvironment=HASH=#tag\n")
        self.assertEqual(unit.value("Environment"), "HASH=#tag")

    def test_repeated_keys_are_kept(self):
        unit = parse_unit("d.service", "[Service]\nExecStart=/a\nExecStart=/b\n")
        self.assertEqual(unit.values("ExecStart"), ["/a", "/b"])

    def test_last_value_wins_for_value(self):
        unit = parse_unit("d.service", "[Service]\nUser=one\nUser=two\n")
        self.assertEqual(unit.value("User"), "two")

    def test_continuation_line_is_joined(self):
        text = "[Service]\nExecStart=/usr/bin/app \\\n    --flag\n"
        unit = parse_unit("d.service", text)
        self.assertEqual(unit.value("ExecStart"), "/usr/bin/app --flag")

    def test_section_scope_is_kept(self):
        text = "[Unit]\nAfter=network.target\n[Service]\nAfter=postgres.service\n"
        unit = parse_unit("d.service", text)
        self.assertEqual(unit.values("After", "Unit"), ["network.target"])
        self.assertEqual(unit.values("After", "Service"), ["postgres.service"])

    def test_line_numbers_are_recorded(self):
        unit = parse_unit("d.service", "[Service]\nUser=app\n")
        entry = unit.entry("User")
        self.assertEqual(entry.line, 2)

    def test_empty_value_is_kept(self):
        unit = parse_unit("d.service", "[Service]\nExecStartPre=\n")
        self.assertEqual(unit.value("ExecStartPre"), "")


class MergeTests(unittest.TestCase):
    def test_drop_in_overrides_scalar(self):
        base = parse_unit("d.service", "[Service]\nUser=app\nProtectSystem=strict\n")
        drop = parse_unit("d.service.d/x.conf", "[Service]\nProtectSystem=no\n")
        merged = merge(base, [drop])
        self.assertEqual(merged.value("ProtectSystem"), "no")
        self.assertEqual(merged.value("User"), "app")

    def test_drop_in_can_reset_list(self):
        base = parse_unit("d.service", "[Service]\nExecStart=/a\n")
        drop = parse_unit("d.conf", "[Service]\nExecStart=\nExecStart=/b\n")
        merged = merge(base, [drop])
        self.assertEqual(merged.values("ExecStart"), ["/a", "", "/b"])


class HelperTests(unittest.TestCase):
    def test_parse_bool(self):
        self.assertTrue(parse_bool("yes"))
        self.assertTrue(parse_bool("TRUE"))
        self.assertFalse(parse_bool("no"))
        self.assertIsNone(parse_bool("maybe"))
        self.assertIsNone(parse_bool(None))

    def test_split_words_honours_quotes(self):
        self.assertEqual(split_words('a "b c" d'), ["a", "b c", "d"])

    def test_split_words_empty(self):
        self.assertEqual(split_words("   "), [])


if __name__ == "__main__":
    unittest.main()
