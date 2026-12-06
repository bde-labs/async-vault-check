# async-vault-check

Offline shape check for an ERC-7540 vault ABI and its ERC-165 interface ids.

[![Checks](https://github.com/bde-labs/async-vault-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/async-vault-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own file
uvx --from git+https://github.com/bde-labs/async-vault-check async-vault-check path/to/abi.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/async-vault-check
async-vault-check path/to/abi.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/async-vault-check.git && cd async-vault-check
python3 -B -m async_vault_check samples/sync_vault.json
```

The bundled sample exits 0:

```
summary: flavour sync-4626, findings 0
note: a shape check of the declared ABI and ids, not a security review; it says nothing about runtime behaviour
```

The command is `python3 -B -m async_vault_check ABI_JSON [--supports IDS] [--share-abi FILE]`. `--bogus`, a missing path, or no path exits 2. Exit 1 when any finding is present. Exit 0 when there are none.

This is an offline checker for the ABI file of an ERC-7540 asynchronous token vault (the JSON list of functions and events that a Solidity build writes). It checks that the request, pending, claimable and operator functions exist with the right types, that the events have the right fields and indexed flags, and that the ERC-165 interface ids a contract says it supports are the ones those functions hash to. It uses the standard library only, calls no network and writes no file. The sample ABIs are invented: no real contract address, deployer, project name or vault ABI, and no code from any real vault is copied.

It checks the declared shape and ids. It cannot see whether `previewDeposit` reverts, whether a request can skip the Claimable state, whether `requestId` fungibility holds, or whether the exchange rate is fair. A clean result does not mean a vault is safe.

## Use

    python3 -B -m async_vault_check ABI_JSON [--supports 0xaaaaaaaa,0xbbbbbbbb] [--share-abi FILE]
    bash check

`ABI_JSON` and `FILE` are paths, or `-` for standard input (for one file only). The ABI is a JSON array of ABI entries (a top-level object with an `abi` array is also accepted). `--supports` lists the ERC-165 ids the contract is said to support (from its source or an `eth_call`; the tool never touches a network); each id is `0x` or nothing, then 8 hex digits, and is lower-cased. `--share-abi` is the ABI of the share token.

Output is one line per finding, `AREA: RULE: DETAIL`, then `summary: flavour NAME, findings N` and a fixed note line. The flavour is `fully-async` (the ABI declares `requestDeposit` and `requestRedeem`), `async-deposit`, `async-redeem`, `sync-4626` (neither request function, and `asset` is declared) or `unknown` (neither, and no `asset`, which is also a `not-a-vault` finding). Exit 1 on any finding, 0 on none, 2 for a usage problem or an input that cannot be used: a file that cannot be read, is empty, is over 1,000,000 bytes, is not UTF-8 or not JSON, repeats a key, has NaN, is not an array, has an entry that is not an object, a function or event without a name, or a type that is missing or malformed, or an id that is not 8 hex digits. The input problem is one stderr line `error: ABI_JSON: <reason>` (or `--share-abi`, `--supports`) and nothing on stdout. Names shown in output are cut to 60 characters and non-ASCII is shown as `?`.

## Rules

- Interface ids: an ERC-165 id is the XOR of the first four bytes of the Keccak-256 hash of each function signature. The tool has its own pure-Python Keccak-256 (the original padding, which differs from NIST SHA-3, so `hashlib.sha3_256` must not be used). The tests reproduce `0xe3bc4e65` (`isOperator(address,address)` and `setOperator(address,bool)`), `0x620ee8e4` (the three redeem functions), `0xce3bbe50` (the three deposit-request functions plus the two controller overloads `deposit(uint256,address,address)` and `mint(uint256,address,address)`), `0x2f0a18c5` (17 signatures: 16 ERC-4626 functions without the ERC-20 methods, plus `share()`) and `0xf815c03d` (`vault(address)`), and the wrong values `0x3a2f2433` (the three deposit-request functions alone) and `0xa8d5fd65` (`share()` alone). The mapping of ids to function sets is the Scout's own derivation, recomputed on Nov 27 and Dec 1, 2026; it is not text from the ERC, which prints the ids but not which functions they cover.
- Surface (`missing-function`, `wrong-types`, `wrong-mutability`, `wrong-output`, `nonstandard-request`): an async flavour needs the operator functions and the functions of each flavour it has (signatures exact). A function with the same name and the same number of inputs but other types is `wrong-types`. `pendingDepositRequest`, `claimableDepositRequest`, `pendingRedeemRequest`, `claimableRedeemRequest` and `isOperator` must be `view`; `requestDeposit` and `requestRedeem` must return `uint256`; `setOperator` must return `bool`. `requestMint` or `requestWithdraw` in the ABI is `nonstandard-request`, because the ERC deliberately has no such functions. A `sync-4626` ABI has no other finding.
- Events (`missing-event`, `wrong-event-types`, `wrong-event-indexed`, `anonymous-event`): `DepositRequest(address indexed controller, address indexed owner, uint256 indexed requestId, address sender, uint256 assets)`, `RedeemRequest(address indexed controller, address indexed owner, uint256 indexed requestId, address sender, uint256 shares)` and `OperatorSet(address indexed controller, address indexed operator, bool approved)`, with exactly these types, indexed flags, and non-anonymous declarations (names are not compared). `OperatorSet` is needed by every async flavour.
- Supports (only with `--supports`): every async vault must list `0xe3bc4e65` or `0x2f0a18c5`; an async-deposit ABI must list `0xce3bbe50` and an async-redeem ABI `0x620ee8e4` (`missing-id`). A flavour id for a flavour the ABI does not have is `claims-missing-surface`. The two wrong ids above are `wrong-id`. `share()` must be declared by an async ABI or one that lists `0x2f0a18c5` (`missing-share`), and `supportsInterface(bytes4) returns (bool)` must be declared (`missing-erc165`). With `--share-abi` the share token must declare `vault(address) returns (address)` (`missing-vault-lookup`), whether or not `--supports` is given.

Types are compared as written in the ABI (a tuple is written as its components in parentheses); aliases such as `uint` are not expanded.

## Open facts and out of scope

Open: whether the ERC authors intend the id sets exactly as derived; whether a future ERC (for example a cancellation extension) changes the ids; how many real vaults declare `supportsInterface` correctly was not measured. Overloads are compared by exact signature. Out of scope: runtime or fuzz behaviour, Solidity source parsing, reading a deployed contract from a node, ERC-4626 rounding, cancellation flows, gas or economic review.

## Contributing

Bug reports and sanitized fixtures are welcome. Open an [issue](https://github.com/bde-labs/async-vault-check/issues) or start a [discussion](https://github.com/bde-labs/async-vault-check/discussions). Run `bash check` from the repository root to verify all tests offline.
