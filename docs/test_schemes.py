# Copyright 2026 Circle Internet Group, Inc. All rights reserved.
#
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Unit tests for docs/schemes.py."""

import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

DOCS_DIR = Path(__file__).parent
if str(DOCS_DIR) not in sys.path:
    sys.path.insert(0, str(DOCS_DIR))

import schemes  # noqa: E402


class SchemesTest(unittest.TestCase):
    def test_generate_count_format_and_uniqueness(self) -> None:
        rows = schemes.generate()
        self.assertEqual(len(rows), 25)
        seen_names = set()
        seen_codes = set()
        for name, family, param, hash_name, code in rows:
            self.assertNotIn(name, seen_names)
            self.assertNotIn(code, seen_codes)
            seen_names.add(name)
            seen_codes.add(code)

            self.assertEqual(len(code), 66)
            self.assertTrue(code.startswith("0x"))
            self.assertEqual(code, code.lower())
            self.assertNotEqual(code, schemes.SCHEME_UNSPECIFIED_CODE)
            # Upper 16 namespace bytes + 4 reserved bytes must be zero (40 hex chars).
            self.assertTrue(code.startswith("0x" + "0" * 40))

            expected_value = (
                (schemes.FAMILY[family] << 32)
                | (schemes.PARAMS[family][param] << 16)
                | schemes.HASH[hash_name]
            )
            self.assertEqual(code, f"0x{expected_value:064x}")

    def test_pinned_published_codes_unchanged(self) -> None:
        by_name = {name: code for name, _, _, _, code in schemes.generate()}
        expected_samples = {
            "ML-DSA-44": "0x0000000000000000000000000000000000000000010000000000000000010008",
            "ML-DSA-65": "0x0000000000000000000000000000000000000000010000000000000000020008",
            "SLH-DSA-SHA2-128s": "0x0000000000000000000000000000000000000000020000000000000000010001",
            "SLH-DSA-SHAKE-256f": "0x0000000000000000000000000000000000000000020000000000000000060008",
            "Falcon-512": "0x0000000000000000000000000000000000000000030000000000000000010008",
            "ETHFalcon": "0x0000000000000000000000000000000000000000030000000000000000010009",
            "ECDSA-P384-SHA384": "0x0000000000000000000000000000000000000000040000000000000000010002",
            "ECDSA-P521-KECCAK256": "0x0000000000000000000000000000000000000000040000000000000000020009",
            "leanSPHINCS rev 1": "0x0000000000000000000000000000000000000000090100000000000000010009",
            "leanSPHINCS rev 2": "0x0000000000000000000000000000000000000000090200000000000000010009",
            "SHRINCS rev 1": "0x00000000000000000000000000000000000000000a0100000000000000010001",
        }
        for name, code in expected_samples.items():
            self.assertEqual(by_name[name], code)

    def test_validate_tables_rejects_invalid_and_duplicate_entries(self) -> None:
        # Zero component IDs must be rejected (bytes32(0) is SCHEME_UNSPECIFIED).
        with self.assertRaises(ValueError):
            schemes.validate_tables(family_table={"BAD": 0}, params_table={}, hash_table={"H": 1})
        with self.assertRaises(ValueError):
            schemes.validate_tables(
                family_table={"F": 1}, params_table={"F": {"p": 0}}, hash_table={"H": 1}
            )
        with self.assertRaises(ValueError):
            schemes.validate_tables(family_table={"F": 1}, params_table={}, hash_table={"H": 0})

        # Out-of-range and boolean IDs must be rejected.
        with self.assertRaises(ValueError):
            schemes.validate_tables(
                family_table={"F": 1 << 64}, params_table={}, hash_table={"H": 1}
            )
        with self.assertRaises(ValueError):
            schemes.validate_tables(
                family_table={"F": 1}, params_table={"F": {"p": 1 << 16}}, hash_table={"H": 1}
            )
        with self.assertRaises(ValueError):
            schemes.validate_tables(
                family_table={"F": True}, params_table={}, hash_table={"H": 1}
            )

        # Duplicate IDs across families, params, or hashes must be rejected.
        with self.assertRaises(ValueError):
            schemes.validate_tables(
                family_table={"A": 1, "B": 1}, params_table={}, hash_table={"H": 1}
            )
        with self.assertRaises(ValueError):
            schemes.validate_tables(
                family_table={"F": 1},
                params_table={"F": {"a": 1, "b": 1}},
                hash_table={"H": 1},
            )
        with self.assertRaises(ValueError):
            schemes.validate_tables(
                family_table={"F": 1}, params_table={}, hash_table={"H1": 1, "H2": 1}
            )

        # Unknown family in PARAMS must be rejected.
        with self.assertRaises(ValueError):
            schemes.validate_tables(
                family_table={"F": 1}, params_table={"MISSING": {"a": 1}}, hash_table={"H": 1}
            )

        # Unassigned hash ID 0x000E must be rejected.
        with self.assertRaises(ValueError):
            schemes.validate_tables(
                family_table={"F": 1}, params_table={}, hash_table={"BAD": 0x000E}
            )

    def test_encode_and_generate_reject_bad_inputs(self) -> None:
        with self.assertRaises(KeyError):
            schemes.encode("UNKNOWN", "44", "SHAKE256")
        with self.assertRaises(KeyError):
            schemes.encode("ML-DSA", "UNKNOWN", "SHAKE256")
        with self.assertRaises(KeyError):
            schemes.encode("ML-DSA", "44", "UNKNOWN")

        original_schemes = list(schemes.SCHEMES)
        try:
            schemes.SCHEMES = original_schemes + [
                ("ML-DSA-44", "ML-DSA", "65", "SHAKE256"),
            ]
            with self.assertRaises(ValueError):
                schemes.generate()

            schemes.SCHEMES = original_schemes + [
                ("ML-DSA-44-DUP", "ML-DSA", "44", "SHAKE256"),
            ]
            with self.assertRaises(ValueError):
                schemes.generate()

            schemes.SCHEMES = original_schemes + [
                (schemes.SCHEME_UNSPECIFIED_NAME, "ML-DSA", "44", "SHA-256"),
            ]
            with self.assertRaises(ValueError):
                schemes.generate()

            # A scheme added to SCHEMES without a PAYLOAD_ENCODINGS entry must fail.
            schemes.SCHEMES = original_schemes + [
                ("ML-DSA-44-SHA256", "ML-DSA", "44", "SHA-256"),
            ]
            with self.assertRaisesRegex(ValueError, "missing PAYLOAD_ENCODINGS"):
                schemes.generate()
        finally:
            schemes.SCHEMES = original_schemes

    def test_validate_payload_encodings_rejects_missing_extra_and_invalid_entries(self) -> None:
        valid = schemes.PayloadEncoding(32, "raw key", "Spec 1.0")

        # Missing entry.
        with self.assertRaisesRegex(ValueError, "missing PAYLOAD_ENCODINGS"):
            schemes.validate_payload_encodings({"A", "B"}, {"A": valid})

        # Orphan entry.
        with self.assertRaisesRegex(ValueError, "unknown schemes"):
            schemes.validate_payload_encodings({"A"}, {"A": valid, "EXTRA": valid})

        # Invalid lengths (zero, negative, bool, exceeding PQRegistry.MAX_BYTES).
        for bad_length in (0, -1, True, schemes.MAX_PAYLOAD_BYTES + 1):
            with self.assertRaises(ValueError):
                schemes.validate_payload_encodings(
                    {"A"}, {"A": schemes.PayloadEncoding(bad_length, "raw key", "Spec 1.0")}
                )

        # Blank encoding or source.
        with self.assertRaises(ValueError):
            schemes.validate_payload_encodings({"A"}, {"A": schemes.PayloadEncoding(32, "   ", "Spec 1.0")})
        with self.assertRaises(ValueError):
            schemes.validate_payload_encodings({"A"}, {"A": schemes.PayloadEncoding(32, "raw key", "")})

    def test_check_passes_against_committed_doc(self) -> None:
        rows = schemes.generate()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = schemes.check(rows)
        self.assertEqual(rc, 0)
        self.assertIn("OK: 25 predefined codes + SCHEME_UNSPECIFIED", out.getvalue())
        self.assertIn("16 payload encoding rows", out.getvalue())

    def test_check_catches_column_drift_missing_unspecified_and_header_issues(self) -> None:
        rows = schemes.generate()
        original = (DOCS_DIR / "SCHEMES.md").read_text(encoding="utf-8")

        cases = [
            # Middle column drift (e.g. parenthetical family name mismatch)
            original.replace("| leanSPHINCS rev 1 | leanSPHINCS rev 1 |", "| leanSPHINCS rev 1 | leanSPHINCS (rev 1) |"),
            # Missing SCHEME_UNSPECIFIED row
            "\n".join(line for line in original.splitlines() if "| SCHEME_UNSPECIFIED |" not in line),
            # Inline-code formatting drift on SCHEME_UNSPECIFIED
            original.replace("| SCHEME_UNSPECIFIED |", "| `SCHEME_UNSPECIFIED` |"),
            # Corrupted hex code
            original.replace("00000000010000000000000000010008", "00000000010000000000000000010007"),
            # Missing predefined codes table header
            original.replace("| Name | Family (`FF`) | Parameter set (`PP`) | Hash (`HH`) | Code |", "| Bad Header |"),
            # Duplicated predefined codes table header
            original + "\n| Name | Family (`FF`) | Parameter set (`PP`) | Hash (`HH`) | Code |\n",
            # Payload encoding length drift
            original.replace("| ML-DSA-44 | 1,312 |", "| ML-DSA-44 | 1,313 |"),
            # Payload encoding wire format drift
            original.replace("Compact FIPS 204 `pkEncode(rho, t1)`", "Expanded FIPS 204 `pkEncode(rho, t1)`", 1),
            # Payload encoding Source column drift
            original.replace("Falcon specification, Section 3.11", "Falcon specification, Section 3.12", 1),
            # Missing scheme from payload encoding table
            original.replace("| Falcon-512, ETHFalcon |", "| Falcon-512 |"),
            # Missing payload encoding table header
            original.replace(
                "| Schemes | Payload length (bytes) | Canonical wire encoding | Source |",
                "| Bad Payload Header |",
            ),
            # Duplicated payload encoding table header
            original + "\n| Schemes | Payload length (bytes) | Canonical wire encoding | Source |\n",
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            for idx, content in enumerate(cases):
                doc_path = Path(tmpdir) / f"SCHEMES_{idx}.md"
                doc_path.write_text(content, encoding="utf-8")
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = schemes.check(rows, doc_path=doc_path)
                self.assertEqual(rc, 1, f"case {idx} should fail check()")
                self.assertTrue(err.getvalue(), f"case {idx} should print diagnostics to stderr")

    def test_cli_flags_and_optimized_mode(self) -> None:
        script = str(DOCS_DIR / "schemes.py")

        # Normal --check succeeds.
        res = subprocess.run([sys.executable, script, "--check"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

        # Optimized mode (-O) still enforces validation and passes --check.
        res_opt = subprocess.run(
            [sys.executable, "-O", script, "--check"], capture_output=True, text=True
        )
        self.assertEqual(res_opt.returncode, 0, res_opt.stderr)

        # Flag typo and mutually exclusive flags must fail non-zero (argparse).
        res_bad = subprocess.run([sys.executable, script, "--chek"], capture_output=True, text=True)
        self.assertNotEqual(res_bad.returncode, 0)
        res_both = subprocess.run(
            [sys.executable, script, "--check", "--payloads"], capture_output=True, text=True
        )
        self.assertNotEqual(res_both.returncode, 0)

        # Both generated markdown tables must appear verbatim in SCHEMES.md.
        doc = (DOCS_DIR / "SCHEMES.md").read_text(encoding="utf-8")
        res_out = subprocess.run([sys.executable, script], capture_output=True, text=True)
        self.assertEqual(res_out.returncode, 0, res_out.stderr)
        self.assertIn(res_out.stdout.strip(), doc)

        res_payloads = subprocess.run(
            [sys.executable, script, "--payloads"], capture_output=True, text=True
        )
        self.assertEqual(res_payloads.returncode, 0, res_payloads.stderr)
        self.assertIn(res_payloads.stdout.strip(), doc)


if __name__ == "__main__":
    unittest.main()
