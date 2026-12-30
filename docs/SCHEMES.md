# PQRegistry Scheme Codes

This document defines the predefined `scheme` codes used with `PQRegistry`.

`PQRegistry` does not validate `scheme` onchain: `register(bytes32 scheme, bytes calldata payload)` stores and emits any caller-supplied `bytes32` value as-is. Consumers use `scheme` to interpret `payload`.

## Namespace

The `scheme` field supports two coexisting namespaces:

| Namespace | Form | Use |
|---|---|---|
| Predefined | `0x00..00 \|\| uint128(id)` (upper 16 bytes zero) | `SCHEME_UNSPECIFIED` (`bytes32(0)`) and codes assigned in this document |
| Custom | Non-zero upper 16 bytes, e.g. `keccak256("vendor.scheme.v1")` | Third-party, experimental, hash-commitment, hybrid, and composite schemes needing no coordination |

Unlisted values with zero upper 16 bytes are reserved and must not be self-assigned.

## Predefined codes

Only the codes listed below have assigned meanings in the predefined namespace. Publishing a code is not a recommendation to use the scheme that it names. Published codes and their payload encodings are append-only and verified against [`docs/schemes.py`](schemes.py) via `python3 docs/schemes.py --check`.

| Name | Family (`FF`) | Parameter set (`PP`) | Hash (`HH`) | Code |
|---|---|---|---|---|
| SCHEME_UNSPECIFIED | reserved | reserved | reserved | `0x0000000000000000000000000000000000000000000000000000000000000000` |
| ML-DSA-44 | ML-DSA | 44 | SHAKE256 | `0x0000000000000000000000000000000000000000010000000000000000010008` |
| ML-DSA-65 | ML-DSA | 65 | SHAKE256 | `0x0000000000000000000000000000000000000000010000000000000000020008` |
| ML-DSA-87 | ML-DSA | 87 | SHAKE256 | `0x0000000000000000000000000000000000000000010000000000000000030008` |
| SLH-DSA-SHA2-128s | SLH-DSA | 128s | SHA-256 | `0x0000000000000000000000000000000000000000020000000000000000010001` |
| SLH-DSA-SHAKE-128s | SLH-DSA | 128s | SHAKE256 | `0x0000000000000000000000000000000000000000020000000000000000010008` |
| SLH-DSA-SHA2-128f | SLH-DSA | 128f | SHA-256 | `0x0000000000000000000000000000000000000000020000000000000000020001` |
| SLH-DSA-SHAKE-128f | SLH-DSA | 128f | SHAKE256 | `0x0000000000000000000000000000000000000000020000000000000000020008` |
| SLH-DSA-SHA2-192s | SLH-DSA | 192s | SHA-256 | `0x0000000000000000000000000000000000000000020000000000000000030001` |
| SLH-DSA-SHAKE-192s | SLH-DSA | 192s | SHAKE256 | `0x0000000000000000000000000000000000000000020000000000000000030008` |
| SLH-DSA-SHA2-192f | SLH-DSA | 192f | SHA-256 | `0x0000000000000000000000000000000000000000020000000000000000040001` |
| SLH-DSA-SHAKE-192f | SLH-DSA | 192f | SHAKE256 | `0x0000000000000000000000000000000000000000020000000000000000040008` |
| SLH-DSA-SHA2-256s | SLH-DSA | 256s | SHA-256 | `0x0000000000000000000000000000000000000000020000000000000000050001` |
| SLH-DSA-SHAKE-256s | SLH-DSA | 256s | SHAKE256 | `0x0000000000000000000000000000000000000000020000000000000000050008` |
| SLH-DSA-SHA2-256f | SLH-DSA | 256f | SHA-256 | `0x0000000000000000000000000000000000000000020000000000000000060001` |
| SLH-DSA-SHAKE-256f | SLH-DSA | 256f | SHAKE256 | `0x0000000000000000000000000000000000000000020000000000000000060008` |
| Falcon-512 | Falcon | 512 | SHAKE256 | `0x0000000000000000000000000000000000000000030000000000000000010008` |
| ETHFalcon | Falcon | 512 | Keccak-256 | `0x0000000000000000000000000000000000000000030000000000000000010009` |
| Falcon-1024 | Falcon | 1024 | SHAKE256 | `0x0000000000000000000000000000000000000000030000000000000000020008` |
| ECDSA-P384-SHA384 | ECDSA | P-384 | SHA-384 | `0x0000000000000000000000000000000000000000040000000000000000010002` |
| ECDSA-P384-KECCAK256 | ECDSA | P-384 | Keccak-256 | `0x0000000000000000000000000000000000000000040000000000000000010009` |
| ECDSA-P521-SHA512 | ECDSA | P-521 | SHA-512 | `0x0000000000000000000000000000000000000000040000000000000000020003` |
| ECDSA-P521-KECCAK256 | ECDSA | P-521 | Keccak-256 | `0x0000000000000000000000000000000000000000040000000000000000020009` |
| leanSPHINCS rev 1 | leanSPHINCS rev 1 | default | Keccak-256 | `0x0000000000000000000000000000000000000000090100000000000000010009` |
| leanSPHINCS rev 2 | leanSPHINCS rev 2 | default | Keccak-256 | `0x0000000000000000000000000000000000000000090200000000000000010009` |
| SHRINCS rev 1 | SHRINCS rev 1 | default | SHA-256 | `0x00000000000000000000000000000000000000000a0100000000000000010001` |

- `leanSPHINCS` and `SHRINCS` are draft candidates. The unsuffixed family IDs (`leanSPHINCS` `0x0900000000000000`, `SHRINCS` `0x0a00000000000000`) are reserved for the final version of each scheme; no predefined code is assigned for them until the specifications are released, and any future codes will be distinct from the `rev N` codes. `rev 1` refers to the pinned drafts under [Specification references](#specification-references).
- **Meaning of the Hash (`HH`) field.** For ML-DSA, SLH-DSA, and Falcon, the hash is internal to the scheme and fixed by the parameter set (for example, ML-DSA uses SHAKE256 to derive `μ` and the challenge, and `SLH-DSA-SHA2-192*` / `256*` also use SHA-512 internally per FIPS 205 Section 11.2.2). For ECDSA, the hash is not part of the core algorithm: it only digests the message into `z`, and the curve and hash can be chosen independently. The `HH` field therefore pins which hash a verifier must apply to the message before ECDSA verification, which is why ECDSA has separate codes per hash (for example `ECDSA-P384-SHA384` and `ECDSA-P384-KECCAK256`).
- **Keccak-256.** Wherever `Keccak-256` appears above, it refers to the Ethereum instantiation of `keccak256` (distinct from NIST SHA3-256).

> **Warning (classical schemes):** `ECDSA-P384-*` and `ECDSA-P521-*` are classical (not post-quantum) transitional schemes. Because `PQRegistry` keeps a single active registration per account, registering an `ECDSA-*` code supersedes any prior post-quantum key on that account.

## Payload encoding

All predefined codes (other than `SCHEME_UNSPECIFIED`) carry **raw public key bytes only**: never hash commitments, envelope wrappers (such as ASN.1, SPKI, or PEM), or hybrid key bundles. Use a Custom scheme code or `SCHEME_UNSPECIFIED` for hash commitments or multi-scheme hybrids. This rule is especially important for `SLH-DSA-*-128s` and `SLH-DSA-*-128f`, whose raw public keys are 32 bytes and cannot be distinguished from a 32-byte hash commitment by length alone.

Each predefined code's canonical wire encoding and defining specification (`Source`) are listed below.

| Schemes | Payload length (bytes) | Canonical wire encoding | Source |
|---|---|---|---|
| ML-DSA-44 | 1,312 | Compact FIPS 204 `pkEncode(rho, t1)` (not expanded NTT matrix), pure mode | FIPS 204, Algorithm 22 and Table 2 |
| ML-DSA-65 | 1,952 | Compact FIPS 204 `pkEncode(rho, t1)`, pure mode | FIPS 204, Algorithm 22 and Table 2 |
| ML-DSA-87 | 2,592 | Compact FIPS 204 `pkEncode(rho, t1)`, pure mode | FIPS 204, Algorithm 22 and Table 2 |
| SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s | 32 | `PK.seed (16 B) \|\| PK.root (16 B)`, pure mode | FIPS 205, Section 9.1 and Table 2 |
| SLH-DSA-SHA2-128f, SLH-DSA-SHAKE-128f | 32 | `PK.seed (16 B) \|\| PK.root (16 B)`, pure mode | FIPS 205, Section 9.1 and Table 2 |
| SLH-DSA-SHA2-192s, SLH-DSA-SHAKE-192s | 48 | `PK.seed (24 B) \|\| PK.root (24 B)`, pure mode | FIPS 205, Section 9.1 and Table 2 |
| SLH-DSA-SHA2-192f, SLH-DSA-SHAKE-192f | 48 | `PK.seed (24 B) \|\| PK.root (24 B)`, pure mode | FIPS 205, Section 9.1 and Table 2 |
| SLH-DSA-SHA2-256s, SLH-DSA-SHAKE-256s | 64 | `PK.seed (32 B) \|\| PK.root (32 B)`, pure mode | FIPS 205, Section 9.1 and Table 2 |
| SLH-DSA-SHA2-256f, SLH-DSA-SHAKE-256f | 64 | `PK.seed (32 B) \|\| PK.root (32 B)`, pure mode | FIPS 205, Section 9.1 and Table 2 |
| Falcon-512, ETHFalcon | 897 | NIST Round 3 public key: 1-byte header (`0x09`) followed by 896 B packed 14-bit coefficients | Falcon specification, Section 3.11 |
| Falcon-1024 | 1,793 | NIST Round 3 public key: 1-byte header (`0x0a`) followed by 1,792 B packed 14-bit coefficients | Falcon specification, Section 3.11 |
| ECDSA-P384-SHA384, ECDSA-P384-KECCAK256 | 97 | Uncompressed SEC 1 point `0x04 \|\| x (48 B) \|\| y (48 B)` on `secp384r1` (big-endian) | SEC 1 v2.0, Section 2.3.3 |
| ECDSA-P521-SHA512, ECDSA-P521-KECCAK256 | 133 | Uncompressed SEC 1 point `0x04 \|\| x (66 B) \|\| y (66 B)` on `secp521r1` (big-endian, zero-left-padded coordinates) | SEC 1 v2.0, Section 2.3.3 |
| leanSPHINCS rev 1 | 36 | `P (18 B) \|\| root (18 B)` (`N = 18`) | `ethereum/lean-sphincs` at `28e21de`, `formal/Scheme/Spec.lean` |
| leanSPHINCS rev 2 | 40 | `P (20 B) \|\| root (20 B)` (`N = 20`) | `ethereum/lean-sphincs` at `b8baf1b`, `formal/Scheme/Spec.lean` |
| SHRINCS rev 1 | 48 | `pk_seed (16 B) \|\| sl_root (16 B) \|\| sf_root (16 B)` | `SHRINCS/shrincs-bip` at `4a01ad5`, `SHRINCS.md` |

## Specification references

### Standardized schemes

- **ML-DSA** (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`): [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- **SLH-DSA** (`SLH-DSA-SHA2-*`, `SLH-DSA-SHAKE-*`): [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
- **Falcon** (`Falcon-512`, `Falcon-1024`): [Falcon NIST Round 3 Specification](https://falcon-sign.info/falcon.pdf) (distinct from the reserved `FN-DSA` family for future FIPS 206)
- **ECDSA** (`ECDSA-P384-*`, `ECDSA-P521-*`): [NIST FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) and [SEC 1 v2.0](https://www.secg.org/sec1-v2.pdf) (`ECDSA-*-KECCAK256` hash messages with Ethereum `keccak256` instead of SHA-384 or SHA-512)

### Pinned draft candidates

- **`leanSPHINCS rev 1`**: [`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs/blob/28e21de4740a7028094fc8ceb29faa6fbd8fcdd3/formal/Scheme/Spec.lean) at commit `28e21de4740a7028094fc8ceb29faa6fbd8fcdd3` (`formal/Scheme/Spec.lean`; 36-byte public key `P || root`). This candidate is distinct from the earlier EIP-8141 `leanEthereum/leanVM` variant (32-byte public key).
- **`leanSPHINCS rev 2`**: [`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs/blob/b8baf1bfaf5037632236cad4cb3479dfc36985fb/formal/Scheme/Spec.lean) at commit `b8baf1bfaf5037632236cad4cb3479dfc36985fb` (PR #90, `formal/Scheme/Spec.lean`; 40-byte public key `P || root` with `N = 20`, FORS `17×10`).
- **`SHRINCS rev 1`**: [`SHRINCS/shrincs-bip`](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/SHRINCS.md) (`SHRINCS.md`, BIP draft v0.2.0) at commit `4a01ad55578d83931ffa4b29f6a8931691725a12` (48-byte public key `pk_seed || sl_root || sf_root`).
- **`ETHFalcon`**: [EIP-8052](https://github.com/ethereum/EIPs/blob/87b0660973602098b162971af93022020755b398/EIPS/eip-8052.md) (draft; `EIPS/eip-8052.md`) at commit `87b0660973602098b162971af93022020755b398`. Keys are standard Falcon-512 keys; only the message signing/verification differs.
