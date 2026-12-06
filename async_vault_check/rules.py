"""The ERC-7540 and ERC-7575 shapes, typed from the ERC texts (CC0). The id-to-function-set mapping is a derivation, not ERC text."""
from typing import List, Tuple

from .keccak import keccak256

MAX_BYTES = 1000000
# A function shape: name, input types, output types (empty means not checked), mutability ("" means not checked).
Shape = Tuple[str, Tuple[str, ...], Tuple[str, ...], str]
# An event shape: a list of (type, indexed) pairs.
EventShape = List[Tuple[str, bool]]

UINT, ADDR = "uint256", "address"
OPERATOR_FUNCS: List[Shape] = [
    ("isOperator", (ADDR, ADDR), (), "view"),
    ("setOperator", (ADDR, "bool"), ("bool",), ""),
]
DEPOSIT_FUNCS: List[Shape] = [
    ("requestDeposit", (UINT, ADDR, ADDR), (UINT,), ""),
    ("pendingDepositRequest", (UINT, ADDR), (), "view"),
    ("claimableDepositRequest", (UINT, ADDR), (), "view"),
    ("deposit", (UINT, ADDR, ADDR), (), ""),
    ("mint", (UINT, ADDR, ADDR), (), ""),
]
REDEEM_FUNCS: List[Shape] = [
    ("requestRedeem", (UINT, ADDR, ADDR), (UINT,), ""),
    ("pendingRedeemRequest", (UINT, ADDR), (), "view"),
    ("claimableRedeemRequest", (UINT, ADDR), (), "view"),
]
# The 16 ERC-4626 functions without the ERC-20 methods, plus share() from ERC-7575.
VAULT_FUNCS: List[Shape] = [
    ("asset", (), (), ""), ("share", (), (), ""), ("totalAssets", (), (), ""),
    ("convertToShares", (UINT,), (), ""), ("convertToAssets", (UINT,), (), ""),
    ("maxDeposit", (ADDR,), (), ""), ("previewDeposit", (UINT,), (), ""), ("deposit", (UINT, ADDR), (), ""),
    ("maxMint", (ADDR,), (), ""), ("previewMint", (UINT,), (), ""), ("mint", (UINT, ADDR), (), ""),
    ("maxWithdraw", (ADDR,), (), ""), ("previewWithdraw", (UINT,), (), ""), ("withdraw", (UINT, ADDR, ADDR), (), ""),
    ("maxRedeem", (ADDR,), (), ""), ("previewRedeem", (UINT,), (), ""), ("redeem", (UINT, ADDR, ADDR), (), ""),
]
VAULT_LOOKUP: Shape = ("vault", (ADDR,), (ADDR,), "")
SUPPORTS_INTERFACE: Shape = ("supportsInterface", ("bytes4",), ("bool",), "")
SHARE_ONLY: Shape = ("share", (), (), "")
REQUEST_DEPOSIT_ONLY: List[Shape] = DEPOSIT_FUNCS[:3]

EVENTS = {
    "DepositRequest": [(ADDR, True), (ADDR, True), (UINT, True), (ADDR, False), (UINT, False)],
    "RedeemRequest": [(ADDR, True), (ADDR, True), (UINT, True), (ADDR, False), (UINT, False)],
    "OperatorSet": [(ADDR, True), (ADDR, True), ("bool", False)],
}
NONSTANDARD = ("requestMint", "requestWithdraw")


def signature(name: str, types: Tuple[str, ...]) -> str:
    return "%s(%s)" % (name, ",".join(types))


def shape_signatures(shapes: List[Shape]) -> List[str]:
    return [signature(name, inputs) for name, inputs, _, _ in shapes]


def interface_id(signatures: List[str]) -> str:
    """ERC-165 id: the XOR of the first four bytes of each Keccak-256 selector, as 0x and 8 hex digits."""
    value = 0
    for text in signatures:
        value ^= int.from_bytes(keccak256(text.encode("ascii"))[:4], "big")
    return "0x%08x" % value


ID_OPERATOR = interface_id(shape_signatures(OPERATOR_FUNCS))
ID_REDEEM = interface_id(shape_signatures(REDEEM_FUNCS))
ID_DEPOSIT = interface_id(shape_signatures(DEPOSIT_FUNCS))
ID_VAULT = interface_id(shape_signatures(VAULT_FUNCS))
ID_SHARE_TOKEN = interface_id(shape_signatures([VAULT_LOOKUP]))
# Wrong ids people type: the three request functions alone, and share() alone.
ID_REQUEST_ONLY = interface_id(shape_signatures(REQUEST_DEPOSIT_ONLY))
ID_SHARE_ONLY = interface_id(shape_signatures([SHARE_ONLY]))
NOTE = "note: a shape check of the declared ABI and ids, not a security review; it says nothing about runtime behaviour"
