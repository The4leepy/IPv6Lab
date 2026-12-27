"""Black-box tests using a built native binary; all fixtures are synthetic.

Run: python3 tests/test_cli.py path/to/logcheck.exe
No network, administrator privileges, or real captures required.
"""
import codecs
import copy
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

EXECUTABLE = pathlib.Path(sys.argv.pop(1)).resolve()
PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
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
        self.assertIn("--version", help_result.stdout)
        for args in [(), ("x", "--route"), ("x", "--foo", "present"),
                     ("x", "--route", "absent", "--route", "unknown")]:
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn("invalid arguments", result.stderr)

    def test_standalone_version_agrees_with_release_metadata(self):
        # Read the source manifest and schema in the test only. The built
        # executable must work from an unrelated empty directory.
        manifest = (PROJECT_ROOT / "moon.mod").read_text(encoding="utf-8")
        versions = re.findall(r'^version\s*=\s*"([^"]+)"\s*$', manifest, re.MULTILINE)
        self.assertEqual(len(versions), 1)
        schema = json.loads((PROJECT_ROOT / "schemas" / "report-v1.schema.json")
                            .read_text(encoding="utf-8"))
        schema_version = schema["properties"]["schema_version"]["const"]
        version = subprocess.run([str(EXECUTABLE), "--version"], cwd=self.root,
                                 text=True, capture_output=True, timeout=10)
        self.assertEqual(version.returncode, 0)
        self.assertEqual(version.stderr, "")
        self.assertEqual(version.stdout,
                         f"IPv6Lab {versions[0]} (JSON schema v{schema_version})\n")
        self.assertEqual(list(self.root.iterdir()), [])
        for args in [("--version", "--json"), ("--version", "missing.log"),
                     ("missing.log", "--version"), ("--version", "--version")]:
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

    def test_json_schema_and_unknown_snapshot(self):
        path = self.write("private path.log", RS + b"\n" + RA + b"\n"
                          b"IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length x\n"
                          b"private raw marker (synthetic)\n")
        result = self.run_cli(path, "--json", "--route", "absent")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        document = json.loads(result.stdout)
        self.assertEqual(set(document), {
            "schema_version", "sample_kind", "reachability_tested",
            "counts", "snapshots", "finding_records", "warning_codes",
        })
        self.assertEqual(document["schema_version"], 1)
        self.assertEqual(document["sample_kind"], "offline_text")
        self.assertIs(document["reachability_tested"], False)
        self.assertEqual(document["counts"], {
            "router_solicitations": 1, "router_advertisements": 1,
            "malformed_candidates": 1, "ignored_nonblank_lines": 1,
        })
        self.assertIsNone(document["snapshots"]["non_link_local_address"])
        self.assertIs(document["snapshots"]["default_route"], False)
        self.assertEqual([item["code"] for item in document["finding_records"]], [
            "advertisement_summary_recognized", "address_snapshot_missing",
            "no_default_route_observed",
        ])
        self.assertTrue(all(isinstance(item["message"], str) and item["message"]
                            for item in document["finding_records"]))
        self.assertEqual(document["warning_codes"], ["malformed_candidate_lines"])
        for private in [str(path), "private raw marker", "fe80"]:
            self.assertNotIn(private, result.stdout)

    def test_json_evidence_matrix(self):
        # Exercise every combination of direction evidence and tri-state host
        # snapshots, both with and without malformed candidates. This checks
        # semantic invariants independently of any JSON Schema validator.
        cases = [
            (b"", 0, 0, "no_supported_summary_recognized"),
            (RS + b"\n", 1, 0, "solicitation_summary_without_advertisement_summary"),
            (RA + b"\n", 0, 1, "advertisement_summary_recognized"),
            (RS + b"\n" + RA + b"\n", 1, 1, "advertisement_summary_recognized"),
        ]
        invalid = b"not a supported prefix ICMP6, router advertisement, length 16\n"
        states = [("present", True), ("absent", False), ("unknown", None)]
        for raw, rs, ra, direction in cases:
            for has_malformed in [False, True]:
                path = self.write(
                    "matrix.log", raw + (invalid if has_malformed else b"") +
                    b"synthetic private marker\n")
                for address_arg, address in states:
                    for route_arg, route in states:
                        with self.subTest(rs=rs, ra=ra, malformed=has_malformed,
                                          address=address_arg, route=route_arg):
                            result = self.run_cli(
                                path, "--json", "--address", address_arg, "--route", route_arg)
                            self.assertEqual(result.returncode, 0)
                            self.assertEqual(result.stderr, "")
                            data = json.loads(result.stdout)
                            self.assertEqual(set(data), {
                                "schema_version", "sample_kind", "reachability_tested",
                                "counts", "snapshots", "finding_records", "warning_codes",
                            })
                            self.assertEqual(data["schema_version"], 1)
                            self.assertEqual(data["sample_kind"], "offline_text")
                            self.assertIs(data["reachability_tested"], False)
                            self.assertEqual(data["counts"], {
                                "router_solicitations": rs,
                                "router_advertisements": ra,
                                "malformed_candidates": int(has_malformed),
                                "ignored_nonblank_lines": 1,
                            })
                            self.assertTrue(all(type(v) is int for v in data["counts"].values()))
                            self.assertEqual(set(data["snapshots"]),
                                             {"non_link_local_address", "default_route"})
                            self.assertIs(data["snapshots"]["non_link_local_address"], address)
                            self.assertIs(data["snapshots"]["default_route"], route)
                            expected = [direction]
                            if address is None:
                                expected.append("address_snapshot_missing")
                            elif address is False:
                                expected.append("no_non_link_local_address_observed")
                            if route is None:
                                expected.append("route_snapshot_missing")
                            elif route is False:
                                expected.append("no_default_route_observed")
                            if address is True and route is True:
                                expected.append("configuration_present_reachability_untested")
                            records = data["finding_records"]
                            self.assertEqual([r["code"] for r in records], expected)
                            self.assertTrue(all(set(r) == {"code", "message"} and
                                                isinstance(r["message"], str) and r["message"]
                                                for r in records))
                            warnings = []
                            if rs == 0 and ra == 0:
                                warnings.append("no_supported_summary")
                            if has_malformed:
                                warnings.append("malformed_candidate_lines")
                            self.assertEqual(data["warning_codes"], warnings)
                            for private in [str(path), "synthetic private marker", "fe80"]:
                                self.assertNotIn(private, result.stdout)

    def test_json_example_reproduces_from_synthetic_capture(self):
        example = PROJECT_ROOT / "examples" / "synthetic-report-v1.json"
        capture = PROJECT_ROOT / "examples" / "synthetic-capture.log"
        result = self.run_cli(capture, "--json", "--address", "present", "--route", "absent")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout), json.loads(example.read_text(encoding="utf-8")))

    def test_optional_standard_json_schema_validator(self):
        # Optional independent Draft 2020-12 validation: a developer may have
        # jsonschema installed. The CLI and normal test suite do not need it.
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            self.skipTest("optional Python jsonschema validator is not installed")
        schema = json.loads((PROJECT_ROOT / "schemas" / "report-v1.schema.json")
                            .read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        example = json.loads((PROJECT_ROOT / "examples" / "synthetic-report-v1.json")
                             .read_text(encoding="utf-8"))
        validator.validate(example)
        for raw in [b"", RS, RA, b"ICMP6, router solicitation, length invalid"]:
            path = self.write("schema.log", raw)
            for state in ["present", "absent", "unknown"]:
                result = self.run_cli(path, "--json", "--address", state, "--route", state)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stderr, "")
                validator.validate(json.loads(result.stdout))
        # Reject structural breakage independently of the producer.
        for field, value in [("schema_version", 2), ("reachability_tested", True),
                             ("warning_codes", ["unknown_warning"]),
                             ("finding_records", []), ("raw_log", "private marker")]:
            sample = copy.deepcopy(example)
            sample[field] = value
            with self.subTest(field=field):
                self.assertFalse(validator.is_valid(sample))
        for count in [-1, 4294967296, "1", True]:
            sample = copy.deepcopy(example)
            sample["counts"]["router_solicitations"] = count
            self.assertFalse(validator.is_valid(sample))
        sample = copy.deepcopy(example)
        sample["snapshots"]["default_route"] = "unknown"
        self.assertFalse(validator.is_valid(sample))
        sample = copy.deepcopy(example)
        sample["finding_records"][0]["code"] = "invented_code"
        self.assertFalse(validator.is_valid(sample))
        sample = copy.deepcopy(example)
        del sample["counts"]["malformed_candidates"]
        self.assertFalse(validator.is_valid(sample))

    def test_json_unsupported_sample_and_failure_contract(self):
        path = self.write("invalid.log", b"IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length x\n")
        result = self.run_cli(path, "--address", "present", "--route", "present", "--json")
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertIs(data["reachability_tested"], False)
        self.assertEqual(data["snapshots"], {
            "non_link_local_address": True, "default_route": True,
        })
        self.assertEqual(data["warning_codes"], [
            "no_supported_summary", "malformed_candidate_lines",
        ])
        self.assertEqual([item["code"] for item in data["finding_records"]], [
            "no_supported_summary_recognized", "configuration_present_reachability_untested",
        ])
        for args, expected in [
            ((path, "--json", "--json"), 2),
            ((self.root / "notfound.log", "--json"), 3),
        ]:
            failure = self.run_cli(*args)
            self.assertEqual(failure.returncode, expected)
            self.assertEqual(failure.stdout, "")
            self.assertTrue(failure.stderr)

    def test_review_regression_no_false_advertisement_or_absence(self):
        raw = (b"warning: IP6 junk > nonsense: ICMP6, router advertisement, length 32\n"
               b"IP6 fe80::a > ff02::1:\n"
               b"    ICMP6, router advertisement, length 32\n")
        path = self.write("unsupported.log", raw)
        text = self.run_cli(path)
        self.assertEqual(text.returncode, 0)
        self.assertIn("RA=0", text.stdout)
        self.assertIn("No supported RS/RA summary recognized", text.stdout)
        self.assertIn("cannot infer absence", text.stdout)
        self.assertNotIn("was captured", text.stdout)
        machine = self.run_cli(path, "--json")
        data = json.loads(machine.stdout)
        self.assertEqual(data["counts"]["router_advertisements"], 0)
        self.assertEqual(data["counts"]["malformed_candidates"], 2)
        self.assertEqual(data["counts"]["ignored_nonblank_lines"], 1)
        self.assertEqual(data["finding_records"][0]["code"], "no_supported_summary_recognized")
        genuine_text = self.run_cli(self.write("rs.log", RS))
        self.assertIn("no supported RA summary recognized", genuine_text.stdout)
        self.assertIn("Cannot infer absence of RA", genuine_text.stdout)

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

    def test_verbose_header_versions(self):
        # Version-specific output spellings from official tcpdump print-ip6.c.
        # Synthetic text only: not a capture or a packet validation test.
        def ra_with_suffix(suffix):
            return (b"IP6 (class 0x01, flowlabel 0x00002, hlim 255, "
                    b"next-header ICMPv6 (58)" + suffix +
                    b") fe80::1 > ff02::1: [icmp6 sum ok] "
                    b"ICMP6, router advertisement, length 16")

        path = self.write("verbose-versions.log", b"\n".join([
            ra_with_suffix(b" payload length: 16"),    # tcpdump 4.99.4
            ra_with_suffix(b", payload length 16"),    # tcpdump 4.99.6
            ra_with_suffix(b", payload length: 16"),   # unsupported hybrid
            ra_with_suffix(b", payload length 65536"), # out of range
        ]))
        result = self.run_cli(path, "--json")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout)["counts"], {
            "router_solicitations": 0, "router_advertisements": 2,
            "malformed_candidates": 2, "ignored_nonblank_lines": 0,
        })

    def test_utf8_signature_unicode_path_and_crlf(self):
        # Only a single signature at file offset zero is metadata.
        prefix = codecs.BOM_UTF8
        original = prefix + RS + b"\r\n" + prefix + RA + b"\r\n" + RA
        path = self.write("合成样例 01.log", original)
        result = self.run_cli(path, "--json")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout)["counts"], {
            "router_solicitations": 1, "router_advertisements": 1,
            "malformed_candidates": 1, "ignored_nonblank_lines": 0,
        })
        self.assertNotIn(path.name, result.stdout)
        self.assertEqual(path.read_bytes(), original)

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
