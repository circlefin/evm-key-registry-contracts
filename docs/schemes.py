#!/usr/bin/env python3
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
"""Generate and verify PQRegistry predefined scheme codes from look-up tables.

Layout of a predefined code (bytes32, big-endian):

    16 zero bytes | reserved (4 bytes, zero) | FF (8) | PP (2) | HH (2)

Only the entries in SCHEMES (plus SCHEME_UNSPECIFIED = bytes32(0)) have assigned
meanings in the predefined namespace. The FAMILY, PARAMS, and HASH tables are
look-ups, not a grammar: they do not make every combination valid.

Usage:
    python3 docs/schemes.py             # print the markdown predefined codes table
    python3 docs/schemes.py --payloads  # print the markdown payload encoding table
    python3 docs/schemes.py --check     # verify both tables against docs/SCHEMES.md (exit 1 on mismatch)
"""

import argparse
import difflib
import sys
from dataclasses import dataclass
from pathlib import Path

SCHEME_UNSPECIFIED_NAME = "SCHEME_UNSPECIFIED"
SCHEME_UNSPECIFIED_CODE = "0x" + "0" * 64
RESERVED_UNASSIGNED_HASH_IDS = frozenset({0x000E})
MAX_PAYLOAD_BYTES = 8192  # PQRegistry.MAX_BYTES


@dataclass(frozen=True)
class PayloadEncoding:
    """Canonical raw public key wire encoding for a predefined scheme."""

    length: int
    encoding: str
    source: str

# ==============================================================================
# APPEND-ONLY / IMMUTABILITY WARNING
# ==============================================================================
# Published codes, payload encodings, and reserved IDs in FAMILY, PARAMS, HASH,
# SCHEMES, and PAYLOAD_ENCODINGS are immutable. NEVER change, delete, or reuse
# any existing value in these tables, including reserved family IDs (FN-DSA,
# XMSS, XMSS-MT, LMS, HSS, leanSPHINCS, SHRINCS) and the intentionally
# unassigned hash ID 0x000E.
#
# PQRegistry.register stores and emits `scheme` as-is, so onchain registrations
# remain bound to their published code forever. Changing one integer below
# silently alters every derived code, and regenerating docs/SCHEMES.md would
# still pass `--check`. Only append new entries.
# ==============================================================================

# FF: algorithm family (uint64, strictly positive).
FAMILY: dict[str, int] = {
    "ML-DSA": 0x0100000000000000,
    "SLH-DSA": 0x0200000000000000,
    "Falcon": 0x0300000000000000,
    "FN-DSA": 0x0330000000000000,  # reserved, no codes yet
    "ECDSA": 0x0400000000000000,
    "XMSS": 0x0500000000000000,  # reserved, no codes yet
    "XMSS-MT": 0x0600000000000000,  # reserved, no codes yet
    "LMS": 0x0700000000000000,  # reserved, no codes yet
    "HSS": 0x0800000000000000,  # reserved, no codes yet
    "leanSPHINCS": 0x0900000000000000,  # reserved for finalized spec
    "leanSPHINCS rev 1": 0x0901000000000000,
    "leanSPHINCS rev 2": 0x0902000000000000,
    "SHRINCS": 0x0A00000000000000,  # reserved for finalized spec
    "SHRINCS rev 1": 0x0A01000000000000,
}

# PP: parameter set within a family (uint16, strictly positive).
PARAMS: dict[str, dict[str, int]] = {
    "ML-DSA": {"44": 0x0001, "65": 0x0002, "87": 0x0003},
    "SLH-DSA": {
        "128s": 0x0001,
        "128f": 0x0002,
        "192s": 0x0003,
        "192f": 0x0004,
        "256s": 0x0005,
        "256f": 0x0006,
    },
    "Falcon": {"512": 0x0001, "1024": 0x0002},
    "ECDSA": {"P-384": 0x0001, "P-521": 0x0002},
    "leanSPHINCS rev 1": {"default": 0x0001},
    "leanSPHINCS rev 2": {"default": 0x0001},
    "SHRINCS rev 1": {"default": 0x0001},
}

# HH: hash function (uint16, strictly positive). 0x000E is intentionally unassigned.
HASH: dict[str, int] = {
    "SHA-256": 0x0001,
    "SHA-384": 0x0002,
    "SHA-512": 0x0003,
    "SHA3-256": 0x0004,
    "SHA3-384": 0x0005,
    "SHA3-512": 0x0006,
    "SHAKE128": 0x0007,
    "SHAKE256": 0x0008,
    "Keccak-256": 0x0009,
    "BLAKE-256": 0x000A,
    "BLAKE-512": 0x000B,
    "BLAKE2s-256": 0x000C,
    "BLAKE2b-512": 0x000D,
    "BLAKE2b-256": 0x000F,
    "BLAKE2b-384": 0x0010,
    "BLAKE3": 0x0011,
}

# Assigned predefined codes: (name, family, parameter set, hash). Append-only.
SCHEMES: list[tuple[str, str, str, str]] = [
    ("ML-DSA-44", "ML-DSA", "44", "SHAKE256"),
    ("ML-DSA-65", "ML-DSA", "65", "SHAKE256"),
    ("ML-DSA-87", "ML-DSA", "87", "SHAKE256"),
]
# SLH-DSA: SHA2 and SHAKE variants for each of the six parameter sets.
for _pp in ("128s", "128f", "192s", "192f", "256s", "256f"):
    SCHEMES += [
        (f"SLH-DSA-SHA2-{_pp}", "SLH-DSA", _pp, "SHA-256"),
        (f"SLH-DSA-SHAKE-{_pp}", "SLH-DSA", _pp, "SHAKE256"),
    ]
SCHEMES += [
    ("Falcon-512", "Falcon", "512", "SHAKE256"),
    ("ETHFalcon", "Falcon", "512", "Keccak-256"),
    ("Falcon-1024", "Falcon", "1024", "SHAKE256"),
    ("ECDSA-P384-SHA384", "ECDSA", "P-384", "SHA-384"),
    ("ECDSA-P384-KECCAK256", "ECDSA", "P-384", "Keccak-256"),
    ("ECDSA-P521-SHA512", "ECDSA", "P-521", "SHA-512"),
    ("ECDSA-P521-KECCAK256", "ECDSA", "P-521", "Keccak-256"),
    ("leanSPHINCS rev 1", "leanSPHINCS rev 1", "default", "Keccak-256"),
    ("leanSPHINCS rev 2", "leanSPHINCS rev 2", "default", "Keccak-256"),
    ("SHRINCS rev 1", "SHRINCS rev 1", "default", "SHA-256"),
]

# Canonical payload encodings, keyed by scheme name. Every entry in SCHEMES must
# have a matching entry here; validate_payload_encodings() enforces exact parity.
_SLH_DSA_ENCODINGS: dict[str, PayloadEncoding] = {
    "128": PayloadEncoding(
        32,
        r"`PK.seed (16 B) \|\| PK.root (16 B)`, pure mode",
        "FIPS 205, Section 9.1 and Table 2",
    ),
    "192": PayloadEncoding(
        48,
        r"`PK.seed (24 B) \|\| PK.root (24 B)`, pure mode",
        "FIPS 205, Section 9.1 and Table 2",
    ),
    "256": PayloadEncoding(
        64,
        r"`PK.seed (32 B) \|\| PK.root (32 B)`, pure mode",
        "FIPS 205, Section 9.1 and Table 2",
    ),
}
_FALCON_512_ENCODING = PayloadEncoding(
    897,
    "NIST Round 3 public key: 1-byte header (`0x09`) followed by 896 B packed 14-bit coefficients",
    "Falcon specification, Section 3.11",
)
_ECDSA_P384_ENCODING = PayloadEncoding(
    97,
    r"Uncompressed SEC 1 point `0x04 \|\| x (48 B) \|\| y (48 B)` on `secp384r1` (big-endian)",
    "SEC 1 v2.0, Section 2.3.3",
)
_ECDSA_P521_ENCODING = PayloadEncoding(
    133,
    r"Uncompressed SEC 1 point `0x04 \|\| x (66 B) \|\| y (66 B)` on `secp521r1` (big-endian, zero-left-padded coordinates)",
    "SEC 1 v2.0, Section 2.3.3",
)

PAYLOAD_ENCODINGS: dict[str, PayloadEncoding] = {
    "ML-DSA-44": PayloadEncoding(
        1312,
        "Compact FIPS 204 `pkEncode(rho, t1)` (not expanded NTT matrix), pure mode",
        "FIPS 204, Algorithm 22 and Table 2",
    ),
    "ML-DSA-65": PayloadEncoding(
        1952,
        "Compact FIPS 204 `pkEncode(rho, t1)`, pure mode",
        "FIPS 204, Algorithm 22 and Table 2",
    ),
    "ML-DSA-87": PayloadEncoding(
        2592,
        "Compact FIPS 204 `pkEncode(rho, t1)`, pure mode",
        "FIPS 204, Algorithm 22 and Table 2",
    ),
    **{
        f"SLH-DSA-{flavor}-{pp}": _SLH_DSA_ENCODINGS[pp[:-1]]
        for pp in ("128s", "128f", "192s", "192f", "256s", "256f")
        for flavor in ("SHA2", "SHAKE")
    },
    "Falcon-512": _FALCON_512_ENCODING,
    "ETHFalcon": _FALCON_512_ENCODING,
    "Falcon-1024": PayloadEncoding(
        1793,
        "NIST Round 3 public key: 1-byte header (`0x0a`) followed by 1,792 B packed 14-bit coefficients",
        "Falcon specification, Section 3.11",
    ),
    "ECDSA-P384-SHA384": _ECDSA_P384_ENCODING,
    "ECDSA-P384-KECCAK256": _ECDSA_P384_ENCODING,
    "ECDSA-P521-SHA512": _ECDSA_P521_ENCODING,
    "ECDSA-P521-KECCAK256": _ECDSA_P521_ENCODING,
    "leanSPHINCS rev 1": PayloadEncoding(
        36,
        r"`P (18 B) \|\| root (18 B)` (`N = 18`)",
        "`ethereum/lean-sphincs` at `28e21de`, `formal/Scheme/Spec.lean`",
    ),
    "leanSPHINCS rev 2": PayloadEncoding(
        40,
        r"`P (20 B) \|\| root (20 B)` (`N = 20`)",
        "`ethereum/lean-sphincs` at `b8baf1b`, `formal/Scheme/Spec.lean`",
    ),
    "SHRINCS rev 1": PayloadEncoding(
        48,
        r"`pk_seed (16 B) \|\| sl_root (16 B) \|\| sf_root (16 B)`",
        "`SHRINCS/shrincs-bip` at `4a01ad5`, `SHRINCS.md`",
    ),
}


def _require_uint(name: str, value: int, bits: int) -> None:
    """Validate that value is a strictly positive unsigned integer fitting in `bits`."""
    if isinstance(value, bool) or not isinstance(value, int) or not (0 < value < (1 << bits)):
        raise ValueError(f"{name} must be an integer in (0, 2^{bits}): got {value!r}")


def validate_tables(
    family_table: dict[str, int] = FAMILY,
    params_table: dict[str, dict[str, int]] = PARAMS,
    hash_table: dict[str, int] = HASH,
) -> None:
    """Validate bounds, uniqueness, and reserved ID invariants across all lookup tables."""
    seen_families: dict[int, str] = {}
    for family, ff in family_table.items():
        _require_uint(f"FAMILY[{family!r}]", ff, 64)
        if ff in seen_families:
            raise ValueError(
                f"duplicate FAMILY id 0x{ff:016x} for {seen_families[ff]!r} and {family!r}"
            )
        seen_families[ff] = family

    for family, params in params_table.items():
        if family not in family_table:
            raise ValueError(f"PARAMS references unknown family {family!r}")
        seen_params: dict[int, str] = {}
        for param, pp in params.items():
            _require_uint(f"PARAMS[{family!r}][{param!r}]", pp, 16)
            if pp in seen_params:
                raise ValueError(
                    f"duplicate PARAMS id 0x{pp:04x} in {family!r} for "
                    f"{seen_params[pp]!r} and {param!r}"
                )
            seen_params[pp] = param

    seen_hashes: dict[int, str] = {}
    for hash_name, hh in hash_table.items():
        _require_uint(f"HASH[{hash_name!r}]", hh, 16)
        if hh in RESERVED_UNASSIGNED_HASH_IDS:
            raise ValueError(f"HASH[{hash_name!r}] uses intentionally unassigned id 0x{hh:04x}")
        if hh in seen_hashes:
            raise ValueError(
                f"duplicate HASH id 0x{hh:04x} for {seen_hashes[hh]!r} and {hash_name!r}"
            )
        seen_hashes[hh] = hash_name


def encode(family: str, param: str, hash_name: str) -> str:
    """Return the bytes32 code as a 0x-prefixed, 64-digit lowercase hex string."""
    ff = FAMILY[family]
    pp = PARAMS[family][param]
    hh = HASH[hash_name]
    _require_uint(f"FAMILY[{family!r}]", ff, 64)
    _require_uint(f"PARAMS[{family!r}][{param!r}]", pp, 16)
    _require_uint(f"HASH[{hash_name!r}]", hh, 16)
    if hh in RESERVED_UNASSIGNED_HASH_IDS:
        raise ValueError(f"HASH[{hash_name!r}] uses intentionally unassigned id 0x{hh:04x}")
    value = (ff << 32) | (pp << 16) | hh  # upper 16 bytes and reserved 4 bytes stay zero
    if not (0 < value < (1 << 128)):
        raise ValueError(f"encoded scheme out of predefined uint128 range: 0x{value:x}")
    return f"0x{value:064x}"


def validate_payload_encodings(
    scheme_names: set[str] | None = None,
    encodings: dict[str, PayloadEncoding] = PAYLOAD_ENCODINGS,
) -> None:
    """Validate that every assigned scheme has a valid PayloadEncoding and no orphans exist."""
    expected_names = scheme_names if scheme_names is not None else {row[0] for row in SCHEMES}
    actual_names = set(encodings)
    missing = sorted(expected_names - actual_names)
    if missing:
        raise ValueError(f"missing PAYLOAD_ENCODINGS entries for: {', '.join(missing)}")
    extra = sorted(actual_names - expected_names)
    if extra:
        raise ValueError(f"PAYLOAD_ENCODINGS references unknown schemes: {', '.join(extra)}")

    for name, spec in encodings.items():
        if (
            isinstance(spec.length, bool)
            or not isinstance(spec.length, int)
            or not (0 < spec.length <= MAX_PAYLOAD_BYTES)
        ):
            raise ValueError(
                f"PAYLOAD_ENCODINGS[{name!r}].length must be an integer in "
                f"(0, {MAX_PAYLOAD_BYTES}]: got {spec.length!r}"
            )
        if not isinstance(spec.encoding, str) or not spec.encoding.strip():
            raise ValueError(f"PAYLOAD_ENCODINGS[{name!r}].encoding must be a non-empty string")
        if not isinstance(spec.source, str) or not spec.source.strip():
            raise ValueError(f"PAYLOAD_ENCODINGS[{name!r}].source must be a non-empty string")


def generate() -> list[tuple[str, str, str, str, str]]:
    """Validate all lookup tables and generate all assigned predefined scheme rows."""
    validate_tables()
    rows: list[tuple[str, str, str, str, str]] = []
    codes: set[str] = set()
    names: set[str] = set()
    for name, family, param, hash_name in SCHEMES:
        if name == SCHEME_UNSPECIFIED_NAME:
            raise ValueError(f"{SCHEME_UNSPECIFIED_NAME} is reserved for bytes32(0)")
        code = encode(family, param, hash_name)
        if code == SCHEME_UNSPECIFIED_CODE:
            raise ValueError(f"{name} encoded to reserved SCHEME_UNSPECIFIED code")
        if code in codes:
            raise ValueError(f"duplicate code {code} for {name!r}")
        if name in names:
            raise ValueError(f"duplicate name {name!r}")
        codes.add(code)
        names.add(name)
        rows.append((name, family, param, hash_name, code))
    validate_payload_encodings(names)
    return rows


def markdown(rows: list[tuple[str, str, str, str, str]]) -> str:
    """Render the complete predefined codes markdown table including SCHEME_UNSPECIFIED."""
    lines = [
        "| Name | Family (`FF`) | Parameter set (`PP`) | Hash (`HH`) | Code |",
        "|---|---|---|---|---|",
        f"| {SCHEME_UNSPECIFIED_NAME} | reserved | reserved | reserved | `{SCHEME_UNSPECIFIED_CODE}` |",
    ]
    for name, family, param, hash_name, code in rows:
        lines.append(f"| {name} | {family} | {param} | {hash_name} | `{code}` |")
    return "\n".join(lines)


def payload_markdown(
    rows: list[tuple[str, str, str, str, str]],
    encodings: dict[str, PayloadEncoding] = PAYLOAD_ENCODINGS,
) -> str:
    """Render the Payload encoding markdown table grouped by (family, param, encoding)."""
    validate_payload_encodings({row[0] for row in rows}, encodings)
    grouped: dict[tuple[str, str, PayloadEncoding], list[str]] = {}
    for name, family, param, _, _ in rows:
        key = (family, param, encodings[name])
        grouped.setdefault(key, []).append(name)

    lines = [
        "| Schemes | Payload length (bytes) | Canonical wire encoding | Source |",
        "|---|---|---|---|",
    ]
    for (_, _, spec), scheme_names in grouped.items():
        names_cell = ", ".join(scheme_names)
        lines.append(f"| {names_cell} | {spec.length:,} | {spec.encoding} | {spec.source} |")
    return "\n".join(lines)


def _check_table(lines: list[str], expected: str, path: Path, label: str) -> bool:
    """Verify a single rendered markdown table verbatim against `lines`."""
    header = expected.splitlines()[0]
    header_indices = [idx for idx, line in enumerate(lines) if line == header]
    if not header_indices:
        print(f"ERROR: {label} table header not found in {path}", file=sys.stderr)
        return False
    if len(header_indices) > 1:
        print(f"ERROR: duplicate {label} table headers found in {path}", file=sys.stderr)
        return False

    start = header_indices[0]
    end = start
    while end < len(lines) and lines[end].startswith("|"):
        end += 1
    actual = "\n".join(lines[start:end])

    if actual != expected:
        diff = difflib.unified_diff(
            actual.splitlines(),
            expected.splitlines(),
            fromfile=f"{path.name} ({label}, actual)",
            tofile=f"schemes.py ({label}, expected)",
            lineterm="",
        )
        print("\n".join(diff), file=sys.stderr)
        return False
    return True


def check(rows: list[tuple[str, str, str, str, str]], doc_path: Path | None = None) -> int:
    """Diff the predefined codes and payload encoding tables verbatim against SCHEMES.md."""
    path = doc_path if doc_path is not None else Path(__file__).parent / "SCHEMES.md"
    lines = path.read_text(encoding="utf-8").splitlines()
    codes_expected = markdown(rows)
    payload_expected = payload_markdown(rows)

    codes_ok = _check_table(lines, codes_expected, path, "predefined codes")
    payload_ok = _check_table(lines, payload_expected, path, "payload encoding")
    if not (codes_ok and payload_ok):
        return 1

    payload_rows = len(payload_expected.splitlines()) - 2
    print(
        f"OK: {len(rows)} predefined codes + {SCHEME_UNSPECIFIED_NAME} and "
        f"{payload_rows} payload encoding rows match {path.name}"
    )
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate or verify the PQRegistry predefined scheme codes and payload encoding tables.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="Compare both generated markdown tables verbatim against docs/SCHEMES.md.",
    )
    mode.add_argument(
        "--payloads",
        action="store_true",
        help="Print the generated markdown payload encoding table.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    rows = generate()
    if args.check:
        return check(rows)
    if args.payloads:
        print(payload_markdown(rows))
        return 0
    print(markdown(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
