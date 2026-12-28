import json
import tempfile
import unittest
from pathlib import Path

from theo_security.false_positive import (
    create_report,
    issue_url,
    sha256_file,
    validate_sha256,
    write_report,
)


class FalsePositiveReportTests(unittest.TestCase):
    def test_hashes_file_and_keeps_only_basename(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "known-safe.exe"
            path.write_bytes(b"known-safe-test-file")
            report = create_report(detection="Test rule", path=path)

            self.assertEqual(report.sha256, sha256_file(path))
            self.assertEqual(report.file_name, "known-safe.exe")
            self.assertEqual(report.file_size, len(b"known-safe-test-file"))

    def test_sha256_validation(self) -> None:
        value = "A" * 64
        self.assertEqual(validate_sha256(value), "a" * 64)
        with self.assertRaises(ValueError):
            validate_sha256("bad")

    def test_issue_url_does_not_include_full_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "installer.exe"
            path.write_bytes(b"installer")
            report = create_report(detection="Suspicious rule", path=path)
            url = issue_url(report)

            self.assertIn("issues/new?", url)
            self.assertNotIn(directory, url)
            self.assertIn("installer.exe", url)

    def test_report_json_is_writable_and_complete(self) -> None:
        report = create_report(
            detection="Known vendor rule",
            sha256="0" * 64,
            context="Signed vendor installer",
        )
        with tempfile.TemporaryDirectory() as directory:
            output = write_report(report, Path(directory) / "nested" / "report.json")
            data = json.loads(output.read_text(encoding="utf-8"))

            self.assertEqual(data["sha256"], "0" * 64)
            self.assertEqual(data["detection"], "Known vendor rule")


if __name__ == "__main__":
    unittest.main()
