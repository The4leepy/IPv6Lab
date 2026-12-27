"""Black-box tests using a built native binary; all fixtures are synthetic.

Run: python3 tests/test_cli.py path/to/logcheck.exe
No network, administrator privileges, or real captures required.
"""
import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

EXECUTABLE = pathlib.Path(sys.argv.pop(1)).resolve()
RS = b"00:00:00 IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 8"
RA = b"00:00:01 IP6 fe80::a > ff02::1: ICMP6, router advertisement, length 16"


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)

    def run_cli(self, *args):
        return subprocess.run([str(EXECUTABLE), *map(str, args)],
                              text=True, capture_output=True, timeout=10)

    def write(self, name, raw):
        path = self.root / name
        path.write_bytes(raw)
        return path

    def test_help_and_invalid_arguments(self):
        help_result = self.run_cli("--help")
        self.assertEqual(help_result.returncode, 0)
        self.assertIn("Usage:", help_result.stdout)
        for args in [(), ("x", "--route"), ("x", "--foo", "present"),
                     ("x", "--route", "absent", "--route", "unknown")]:
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn("invalid arguments", result.stderr)

    def test_synthetic_report_and_read_only(self):
        path = self.write("space name.log", RS + b"\r\n" + RA + b"\n" +
                          b"IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length x\n"
                          b"private raw marker (synthetic)\n")
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        result = self.run_cli(path, "--address", "present", "--route", "absent")
        self.assertEqual(result.returncode, 0)
        self.assertIn("RS=1 RA=1 malformed=1 ignored=1", result.stdout)
        self.assertIn("no IPv6 default route", result.stdout)
        self.assertNotIn("private raw marker", result.stdout)
        self.assertNotIn("fe80", result.stdout)
        self.assertEqual(result.stderr, "")
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), before)

    def test_unknown_snapshot_and_empty_file(self):
        path = self.write("empty.log", b"")
        result = self.run_cli(path)
        self.assertEqual(result.returncode, 0)
        self.assertIn("RS=0 RA=0 malformed=0 ignored=0", result.stdout)
        self.assertIn("no supported RS/RA summary recognized", result.stdout)
        self.assertIn("No address snapshot was supplied", result.stdout)
        self.assertIn("No route snapshot was supplied", result.stdout)

    def test_unrecognized_content_not_diagnosed(self):
        path = self.write("unknown.log", b"garbage input\n")
        result = self.run_cli(path)
        self.assertEqual(result.returncode, 0)
        self.assertIn("ignored=1", result.stdout)
        self.assertIn("no supported RS/RA summary recognized", result.stdout)

    def test_missing_and_directory(self):
        missing = self.run_cli(self.root / "missing.log")
        self.assertEqual(missing.returncode, 3)
        self.assertIn("cannot read", missing.stderr)
        directory = self.run_cli(self.root)
        self.assertEqual(directory.returncode, 3)
        self.assertIn("regular file", directory.stderr)
        self.assertEqual(missing.stdout + directory.stdout, "")

    def test_symlink_and_fifo(self):
        path = self.write("good.log", RS)
        link = self.root / "linked.log"
        try:
            link.symlink_to(path)
        except (OSError, NotImplementedError):
            self.skipTest("symlink unavailable")
        result = self.run_cli(link)
        self.assertEqual(result.returncode, 3)
        self.assertIn("regular file", result.stderr)
        if hasattr(os, "mkfifo"):
            fifo = self.root / "fifo.log"
            os.mkfifo(fifo)
            result = self.run_cli(fifo)
            self.assertEqual(result.returncode, 3)
            self.assertIn("regular file", result.stderr)

    def test_invalid_utf8(self):
        result = self.run_cli(self.write("broken.log", RS + b"\n\xff\x80"))
        self.assertEqual(result.returncode, 3)
        self.assertIn("valid UTF-8", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_file_size_bound(self):
        limit = 1024 * 1024
        exact = self.run_cli(self.write("exact.log", b"\n" * limit))
        self.assertEqual(exact.returncode, 0)
        oversize = self.run_cli(self.write("large.log", b"\n" * (limit + 1)))
        self.assertEqual(oversize.returncode, 3)
        self.assertIn("1 MiB limit", oversize.stderr)
        self.assertEqual(oversize.stdout, "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
