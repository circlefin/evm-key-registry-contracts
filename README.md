# evm-key-registry-contracts

Minimal, immutable EVM smart contracts for post-quantum (PQ) key registration, covering both direct onchain registration (`PQRegistry`) and relayed, non-EVM, or commit-and-reveal flows (`PQSignatureLog`). The contracts in `src/` have been externally audited.

Neither contract defines a recovery process, holds or locks funds, or changes how wallets sign transactions. Neither contract checks the contents of submitted data, and neither verifies any signature itself, classical or post-quantum: `PQRegistry` relies on standard EVM `msg.sender` caller identity so an address can write only to its own record, while `PQSignatureLog` logs arbitrary non-empty bytes (within size limits) from any submitter without checking who signed them. A registration or entry is not proof of ownership or control of any address.

Circle may use registrations in `PQRegistry` as evidence of ownership if it ever has to recover funds, has not committed to any specific recovery route or any USDC contract change, and makes no commitment as to whether or how it will use any registration or `PQSignatureLog` entry. See [Circle Developer Terms](https://console.circle.com/legal/developer-terms) for more information.

## Contracts

### `PQRegistry` (`src/PQRegistry.sol`, `src/interfaces/IPQRegistry.sol`)

An immutable, non-upgradeable, append-only key registry that binds calling EVM accounts (`msg.sender`) to opaque post-quantum key payloads anchored to `block.number` and `block.timestamp`.

- **Zero governance & minimal attack surface:** No constructor arguments, no admin keys, no proxy upgradeability, no pause switch, no protocol fees (callers pay only network gas), and no external calls.
- **Direct account binding (EOAs and SCAs):** Works identically for EOAs, EIP-7702 delegated EOAs, and smart contract accounts (Safe multisigs, ERC-4337 accounts, timelocks) via `msg.sender`. Rejects reserved low addresses (`uint160(msg.sender) <= 0xFFFF`) with `InvalidSender()` so precompiles and protocol entry-point constants (such as EIP-8141 `ENTRY_POINT`) cannot become shared catch-all accounts. Accounts that cannot call `PQRegistry` directly include undeployed counterfactual smart contract accounts (which can deploy first or use [ERC-6492](https://eips.ethereum.org/EIPS/eip-6492) with `PQSignatureLog`), fixed-function contracts (such as escrows, vesting contracts, liquidity pools, and bridges), and customers of custodial pooled wallets.
- **Single active registration per account per chain (append-only history):** A registration is recorded only on the chain where it is submitted and does not apply to the same address on any other chain, for both EOAs and smart contract accounts. Each account maps to an append-only `Registration[]` array. Calling `register(bytes32 scheme, bytes calldata payload)` appends a new entry that supersedes the prior active binding without mutating or deleting history. Splitting a multi-key bundle across multiple `register()` calls does not keep earlier keys active; encode multi-scheme hybrids or multi-key bundles in a single payload (or as a 32-byte hash commitment when they exceed `MAX_BYTES`, such as four `ML-DSA-87` keys at 10,368 bytes) under a custom scheme code or `SCHEME_UNSPECIFIED`.
- **Explicit revocation (`revoke()`):** Appends a revocation tombstone (`isRevocation = true`, `scheme = bytes32(0)`, `payload = ""`) without erasing prior entries, reverting with `NoActiveRegistration()` if no active registration exists.
- **Permanent onchain records & compromised-key risk:** Registrations and revocation tombstones are permanent and cannot be deleted onchain, so callers can make their own privacy assessments before submitting data. If an account's key is compromised, an attacker can submit a registration or revocation on that account's behalf. `getRegistrationAtBlock()` returns only the latest entry at or before `cutoffBlock`, so a later entry supersedes an earlier one. Account holders are responsible for monitoring registrations associated with addresses they control, and wallet and custody providers are encouraged to surface `Registered` and `Revoked` events for the accounts they manage as security alerts.
- **No uniqueness or proof-of-possession check:** `PQRegistry` does not enforce global key uniqueness or verify proof of possession onchain. Any account can copy and register another account's payload. `Registered` indexes `payloadHash`, so consumers can search for every registration of the same payload. Consumers must not assume a registered key belongs to a single account, and any offchain claim or proof-of-control message signed with a registered PQ key should bind the target account, chain, and `PQRegistry` contract address.
- **Open `bytes32` `scheme` tag:** Unvalidated onchain (`SCHEME_UNSPECIFIED = bytes32(0)`) and indexed on `Registered`. Leading-zero values (`0x00..00 || uint128(id)`) are reserved for the predefined scheme codes defined in [`docs/SCHEMES.md`](docs/SCHEMES.md), while non-zero upper 16-byte values (such as `keccak256(...)` hashes) support collision-free custom schemes without contract upgrades.
- **Payload bounds:** Enforces `0 < payload.length <= MAX_BYTES` (`MAX_BYTES = 8192`, 8 KiB), which accommodates standard PQ public keys (such as 1,952 B ML-DSA-65 and 48 B SLH-DSA-192s). Callers with larger payloads can register a hash commitment (such as a 32-byte hash) under a custom scheme code or `SCHEME_UNSPECIFIED` (every other predefined scheme code in [`docs/SCHEMES.md`](docs/SCHEMES.md) carries raw public key bytes only, never a hash commitment).
- **Informational caller classification (`fromEOA`):** Records `fromEOA = (tx.origin == msg.sender && msg.sender.code.length == 0)` on each entry (never used for access control). Treat `fromEOA == true` as a best-effort heuristic rather than a hard guarantee of a direct EOA transaction, because aliased L1-to-L2 contract calls (for example, OP-Stack deposits or Arbitrum retryable redemptions) and cross-VM calls can also satisfy this condition. `fromEOA == false` covers smart contract accounts, non-wallet contracts, contract constructors, and EIP-7702 delegated EOAs.
- **Cutoff lookup (`getRegistrationAtBlock(address account, uint64 cutoffBlock)`):** Reverts with `FutureCutoffBlock(cutoffBlock, block.number)` if `cutoffBlock > block.number`. Performs an O(log n) upper-bound binary search over `account`'s append-only history and returns `(bool active, Registration memory record)`:
  - `(true, record)` when the latest entry at or before `cutoffBlock` is active.
  - `(false, record)` with `record.isRevocation == true` when the latest entry at or before `cutoffBlock` is a revocation tombstone (preserving revocation `blockNumber`, `timestamp`, and `fromEOA`).
  - `(false, empty)` when no entry exists at or before `cutoffBlock`.
  - When multiple entries for an account are mined in `cutoffBlock`, `getRegistrationAtBlock()` returns the latest entry mined in that block.
  - The result is final for `cutoffBlock` only when read at a finalized block whose `block.number` is greater than `cutoffBlock`; earlier reads can miss entries mined at `cutoffBlock`.
- **Chain-specific `block.number` semantics:** Cutoff block numbers are chain-specific. On chains where Solidity `block.number` reflects parent/L1 height rather than L2 height (such as Arbitrum and Arb-stack chains), do not pass an L2 block number as `cutoffBlock`: an L2 block higher than the L1 height reverts with `FutureCutoffBlock`, while on newer chains where L2 height is still lower than L1 height it will silently return empty or older entries. Convert L2 cutoffs to their anchored parent/L1 block when calling `getRegistrationAtBlock`, or read state at the target L2 `blockTag` (archive/snapshot) or receipt L2 block numbers if sub-L1-block precision is needed.

### `PQSignatureLog` (`src/PQSignatureLog.sol`, `src/interfaces/IPQSignatureLog.sol`)

An immutable, non-upgradeable, append-only companion log for anchoring arbitrary offchain `(signature, payload)` byte pairs, where `signature` can be a raw signature or a hash commitment (for offline, unused-EOA commit-and-reveal, relayed, and cross-ecosystem use cases), independently of `PQRegistry`. Whoever submits an entry pays the Arc transaction fee. Circle deploys `PQSignatureLog` on Arc only.

- **Choosing between `PQRegistry` and `PQSignatureLog`:**
  - **Use `PQRegistry` when** an account can call `PQRegistry.register()` directly on its home chain, such as deployed smart contract accounts or EOAs whose classical public key is already exposed onchain (calling `register()` from a never-used EOA reveals its `secp256k1` public key).
  - **Use `PQSignatureLog` when** direct registration on the home chain isn't possible (offline, relayed, or cross-ecosystem flows), or when an EOA's classical public key has never been exposed and you want to keep it hidden via commit-and-reveal (submit only a hash commitment from a separate account; see [EOA public key exposure and commit-and-reveal](#shared-operational-considerations)).
- **`PQSignatureLog` limits:** When using `PQSignatureLog`, account for its limits, including but not limited to:
  - Smart contract signers must be checked with `isValidSignature` at the entry's mined block, never at latest state, since their signers can change after the entry is made.
  - Entries are stamped only with this chain's block number and timestamp, so an entry for an account on another chain maps to that account's home-chain state only approximately.
  - Signers should sign framed messages such as EIP-712 or EIP-191 rather than raw 32-byte digests, which many wallets disable or flag.
  - The signed `payload` should bind the target `logChainId` and `logContract`. The contract never inspects `payload`, so an unbound entry from another deployment, such as a testnet, can be replayed here.
  - Offchain consumers should check event bytes against the stored `signatureHash` and `payloadHash`, accept only canonical signatures (such as 65-byte low-`s` ECDSA), and support [ERC-6492](https://eips.ethereum.org/EIPS/eip-6492) for undeployed smart contract accounts.
  - Offchain-only replay protection: different signature bytes can authorize the same payload (ERC-2098 compact signatures, different Safe signers, padded ERC-1271 signatures), and anyone can resubmit an older `(signature, payload)` pair at a later block, appending it at a higher `index` and later `blockNumber`. Consumers must never derive a signer's latest state from log position (`index`, `blockNumber`, or the count that `getSignedRegistrationCountAtBlock()` returns), or a replayed registration will make a revoked or rotated key appear active again. Deduplicate by `payloadHash` keeping the earliest valid entry, order rotations by a monotonic signed nonce or timestamp, and ignore messages whose monotonic value does not advance past the highest accepted value for that signer (offline or air-gapped signers must track nonces carefully to avoid reuse).
  - There is no `revoke()` and empty payloads are rejected, so the payload format should reserve a revocation message that lets an offline user revoke a compromised key at a higher nonce without supplying a replacement key.
- **Zero governance & minimal attack surface:** No constructor arguments, no admin keys, no proxy upgradeability, no pause switch, no protocol fees (the submitter pays only network gas), and no external calls. Separated from `PQRegistry` so relayed entries, whose signatures the contract does not check, never mix with direct `msg.sender` registrations.
- **No unsigned relayer metadata, untrusted submitter, and O(1) onchain reads:** `registerWithSignature(bytes calldata signature, bytes calldata payload)` omits top-level tag parameters so third-party relayers cannot spoof metadata, and performs no access control or onchain deduplication. Anyone can resubmit an observed `(signature, payload)` pair or flood the log with arbitrary bytes (from about 0.1M gas for a minimal entry), so `submitter` is not attributable to the signer; callers encode format tags, domain prefixes, target `(chain, account)`, and monotonic nonces inside the signed `payload`, and offchain consumers must verify signatures against the payload signer and ignore `submitter`. Onchain smart contracts must not scan `PQSignatureLog` linearly (`O(n)` scans can exceed the block gas limit); onchain consumers must accept an entry `index` as input and verify it in `O(1)`. Checking one entry by `index` shows only that those bytes were logged; it cannot show that no other entry supersedes or revokes it.
- **Compact storage commitments & event-log data availability:** Appends 3 fixed storage slots (`blockNumber`/`timestamp`, `keccak256(signature)`, `keccak256(payload)`) and emits full `signature` and `payload` bytes in `SignedRegistered` (avoiding full-bytes `SSTORE` costs). Because full bytes live solely in event logs, long-term availability depends on archive nodes or offchain log indexers retaining historical `SignedRegistered` events and validating their hashes against onchain commitments.
- **Size bounds:** Enforces non-empty `signature` and `payload` with `signature.length + payload.length <= MAX_COMBINED_BYTES` (`MAX_COMBINED_BYTES = 65_536`, 64 KiB combined), letting callers split the budget between a large PQ signature (such as a 29,792 B SLH-DSA-256s or 49,856 B SLH-DSA-256f signature) and a payload.
- **Cutoff prefix lookup (`getSignedRegistrationCountAtBlock(uint64 cutoffBlock)`):** Reverts with `FutureCutoffBlock(cutoffBlock, block.number)` if `cutoffBlock > block.number`. Performs an O(log n) binary search returning the count `N` of signed registrations mined at or before `cutoffBlock` (indices `0` through `N - 1`). Indices `0` through `N - 1` form the exact pre-cutoff prefix only when read at a finalized block whose `block.number` is greater than `cutoffBlock`; earlier reads can miss entries mined at `cutoffBlock`.

### Shared operational considerations

- **EOA public key exposure and commit-and-reveal:** Calling `PQRegistry.register()` from a previously unused EOA sends a signed transaction that exposes its classical `secp256k1` public key onchain. Submitting a raw ECDSA signature to `PQSignatureLog` also exposes the signer's `secp256k1` public key (recoverable from the signature and signed message). To keep an unused EOA's classical public key hidden until needed, a separate account can submit a hash commitment to the ECDSA signature through `PQSignatureLog`, if supported by consumers. Circle ships no commit-and-reveal tooling; callers must design the flow themselves, for example by submitting the commitment as the `signature` argument and marking the entry as a commitment inside the `payload`.
- **Host-chain constraints (non-exhaustive):** Individual chains can impose tighter storage gas or block gas limits than either contract. Check the target chain's current gas limits before submitting large payloads, or register a 32-byte hash commitment under a custom scheme code or `SCHEME_UNSPECIFIED`:
  - **Sei:** Higher storage-slot gas costs relative to the block gas limit can prevent large `PQRegistry` payloads from fitting in a block.
  - **HyperEVM:** Large `PQRegistry` transactions can exceed the standard block gas limit and require opting into large blocks.

## Prerequisites

- [Foundry](https://book.getfoundry.sh/getting-started/installation) (v1.7.1)
- Node.js 22+
- Yarn (via Corepack)
- Python 3.10+ (CI uses 3.12), for verifying [`docs/SCHEMES.md`](docs/SCHEMES.md)

## Getting Started

```bash
# Install Foundry dependencies (forge-std, pinned in foundry.lock)
forge install --no-git foundry-rs/forge-std@8b531a016f15f761a632f5149a828228573420fc

# Install NPM dependencies (solhint)
corepack enable
yarn install

# Build
make build

# Test (unit, 10,000-run fuzz, and stateful invariant suites)
make test

# Verify predefined scheme codes and payload encoding tables
make check-schemes

# Lint
make lint

# Coverage
forge coverage
```

## Architecture

- **Solidity:** `0.8.35` (`evm_version = "cancun"`, pinned in `foundry.toml`)
- **Build & Test:** Foundry (`forge`)
- **Linting:** Solhint (`make lint`) and `forge fmt`
- **Scheme Codes:** Predefined codes and payload encodings in [`docs/SCHEMES.md`](docs/SCHEMES.md), verified by `docs/schemes.py` (`make check-schemes`)

## Deployment

`PQRegistry` and `PQSignatureLog` are immutable contracts with no proxy, admin, initializer, constructor arguments, or immutable variables, so each contract's deployed runtime bytecode is identical on every chain where it is deployed. `PQRegistry` uses one canonical `CREATE2` address across supported EVM mainnets and one across supported EVM testnets. Circle deploys `PQSignatureLog` on **Arc** (Arc mainnet and Arc testnet) only.

The externally audited contract build is deployed at the following canonical `CREATE2` addresses. Before interacting with a contract on a given chain, verify its onchain bytecode against this repository (see [Verifying a deployment](#verifying-a-deployment)).

| Contract | Scope | Testnet | Mainnet |
|---|---|---|---|
| `PQRegistry` | Supported EVM chains | `0x316987154ce657B7Fb0BA56F67Fb784966774A5e` | `0x878231F41DA08c3F5dE43a3dD552634262De2BD8` |
| `PQSignatureLog` | Arc only | `0x550167Fa4b0AB26964dbd2f5934C09138b3b9EBB` | `0xE87B0bd9e1e8a2Bee9dF891DbE562d132803CF07` |

`PQRegistry` requires a chain with Cancun EVM support because `getRegistration()` and `getRegistrationAtBlock()` use `MCOPY`.

### Verifying a deployment

Anyone can verify an onchain deployment against this repository without sending a transaction or using any keys. Set `CONTRACT_ADDRESS` to the canonical address for the target environment and `RPC_URL` to an RPC endpoint for the chain:

```bash
# Check that code exists at the address (0x means the contract is not deployed on this chain)
cast code "$CONTRACT_ADDRESS" --rpc-url "$RPC_URL"

# Hash the onchain runtime bytecode
cast code "$CONTRACT_ADDRESS" --rpc-url "$RPC_URL" | cast keccak

# Reproduce the expected runtime bytecode hash locally from this checkout
cast keccak "$(forge inspect PQRegistry deployedBytecode)"
cast keccak "$(forge inspect PQSignatureLog deployedBytecode)"
```

Compare both hashes against the runtime bytecode hashes for the externally audited build:

| Contract | Runtime bytecode hash |
|---|---|
| `PQRegistry` | `0x0edf067849c1e47bb71b401c1d786f1a3750d9bed1df92bce48a9d7277fd27ea` |
| `PQSignatureLog` | `0xedbc292c2897bbff542b58d40881392f20f0426435006b3e9f41de0db5d48ff6` |

## License

For license information, see [LICENSE](LICENSE).
