"""Exercise release updates in memory, without changing project files."""
import sys
import unittest

sys.dont_write_bytecode = True
import version as release


class ReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = {p: (release.ROOT / p).read_text(encoding="utf-8") for p in release.FILES}
        cls.base = cls.files[release.PROJECT]
        cls.current, cls.number = release.validate(cls.files)
        cls.next_files = release.advance(cls.files, ["无", "更新测试", "无"])

    def test_single_increment(self):
        self.assertEqual(release.validate(self.next_files, self.base),
                         (release.next_version(self.current), self.number + 1))
        self.assertEqual(release.next_version("0.1.9"), "0.1.10")
        self.assertTrue(self.next_files[release.LOG].endswith(
            self.files[release.LOG].split("\n## ", 1)[1]))

    def test_planned_milestone(self):
        self.assertTrue(release.adjacent("0.1.9", "0.2.0"))
        self.assertTrue(release.adjacent("0.1.9", "0.1.10"))
        self.assertFalse(release.adjacent("0.1.8", "0.2.0"))
        self.assertFalse(release.adjacent("0.2.0", "0.3.0"))
        with self.assertRaises(ValueError):
            release.advance(self.files, ["测试", "无", "无"], "0.9.0")

    def test_same_pr_can_update_notes(self):
        files = self.next_files.copy()
        files[release.LOG] = files[release.LOG].replace("更新测试", "补充验证结果", 1)
        release.validate(files, self.base)

    def test_missing_or_double_increment(self):
        with self.assertRaises(ValueError):
            release.validate(self.files, self.base)
        twice = release.advance(self.next_files, ["无", "无", "修复测试"])
        with self.assertRaises(ValueError):
            release.validate(twice, self.base)

    def test_stale_release_file(self):
        for path in release.FILES:
            with self.subTest(path=path), self.assertRaises(ValueError):
                release.validate({**self.next_files, path: self.files[path]}, self.base)

    def test_invalid_notes(self):
        for notes in (["无"] * 3, ["无", "一行\n二行", "无"], ["", "内容", "无"]):
            with self.subTest(notes=notes), self.assertRaises(ValueError):
                release.advance(self.files, notes)

    def test_missing_category_and_duplicate_version(self):
        log = self.next_files[release.LOG]
        for bad in (log.replace("- **修复** 无\n", "", 1), log + "\n" + log):
            with self.assertRaises(ValueError):
                release.validate({**self.next_files, release.LOG: bad}, self.base)

    def test_bootstrap_is_limited_to_the_legacy_base(self):
        with self.assertRaises(ValueError):
            release.validate(self.next_files, self.base, bootstrap=True)
        if (self.current, self.number) == ("0.1.4", 6):
            legacy = self.base.replace("MARKETING_VERSION = 0.1.4;", "MARKETING_VERSION = 0.1.1;")
            legacy = legacy.replace("CURRENT_PROJECT_VERSION = 6;", "CURRENT_PROJECT_VERSION = 2;")
            release.validate(self.files, legacy, bootstrap=True)
            release.validate(self.next_files, legacy, bootstrap=True)
            with self.assertRaises(ValueError):
                release.validate(self.files, legacy)
            twice = release.advance(self.next_files, ["无", "无", "修复测试"])
            with self.assertRaises(ValueError):
                release.validate(twice, legacy, bootstrap=True)

    def test_inconsistent_build(self):
        project = self.base.replace(f"CURRENT_PROJECT_VERSION = {self.number};",
                                    "CURRENT_PROJECT_VERSION = 0;", 1)
        with self.assertRaises(ValueError):
            release.project_version(project)


if __name__ == "__main__":
    unittest.main()
