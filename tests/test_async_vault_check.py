import contextlib
import hashlib
import io
import json
import os
import sys
import unittest
from typing import Any, Dict, List, Optional, Tuple

from async_vault_check import rules
from async_vault_check.checks import evaluate
from async_vault_check.cli import main
from async_vault_check.keccak import keccak256
from async_vault_check.model import InputError, load_abi
from async_vault_check.rules import NOTE, interface_id

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
Doc = Dict[str, Any]
ADDR, UINT = "address", "uint256"


def func(name: str, inputs: Tuple[str, ...], outputs: Tuple[str, ...] = (), mut: str = "nonpayable") -> Doc:
    return {
        "type": "function",
        "name": name,
        "inputs": [{"name": "p", "type": t} for t in inputs],
        "outputs": [{"name": "r", "type": t} for t in outputs],
        "stateMutability": mut,
    }


def event(name: str, kinds: List[Tuple[str, bool]], anonymous: bool = False) -> Doc:
    return {"type": "event", "name": name, "anonymous": anonymous, "inputs": [{"name": "e", "type": t, "indexed": ix} for t, ix in kinds]}


def good_funcs(shapes: List[rules.Shape]) -> List[Doc]:
    return [func(n, i, o or (UINT,), m or "nonpayable") for n, i, o, m in shapes]


REQUEST_EVENT = [(ADDR, True), (ADDR, True), (UINT, True), (ADDR, False), (UINT, False)]
OPERATOR_EVENT = [(ADDR, True), (ADDR, True), ("bool", False)]
ERC165 = func("supportsInterface", ("bytes4",), ("bool",), "view")
SHARE = func("share", (), (ADDR,), "view")
ASSET = func("asset", (), (ADDR,), "view")


def deposit_abi() -> List[Doc]:
    return good_funcs(rules.OPERATOR_FUNCS + rules.DEPOSIT_FUNCS) + [event("DepositRequest", REQUEST_EVENT), event("OperatorSet", OPERATOR_EVENT)]


def redeem_abi() -> List[Doc]:
    return good_funcs(rules.OPERATOR_FUNCS + rules.REDEEM_FUNCS) + [event("RedeemRequest", REQUEST_EVENT), event("OperatorSet", OPERATOR_EVENT)]


def full_abi() -> List[Doc]:
    return good_funcs(rules.OPERATOR_FUNCS + rules.DEPOSIT_FUNCS + rules.REDEEM_FUNCS) + [
        event("DepositRequest", REQUEST_EVENT), event("RedeemRequest", REQUEST_EVENT), event("OperatorSet", OPERATOR_EVENT)]


def check(entries: Any, ids: Optional[List[str]] = None, share: Optional[Any] = None) -> Tuple[str, List[Tuple[str, str]]]:
    flavour, found = evaluate(load_abi(json.dumps(entries).encode("utf-8")), ids, load_abi(json.dumps(share).encode("utf-8")) if share is not None else None)
    return flavour, [(area, rule) for area, rule, _ in found]


def without(entries: List[Doc], name: str) -> List[Doc]:
    return [e for e in entries if e.get("name") != name]


def run(args: List[str], stdin: Optional[bytes] = None) -> List[object]:
    out, err = io.StringIO(), io.StringIO()
    saved = sys.stdin
    if stdin is not None:
        sys.stdin = io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
    finally:
        sys.stdin = saved
    return [code, out.getvalue(), err.getvalue()]


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name)


class AsyncVaultCheckTest(unittest.TestCase):
    def test_keccak_is_not_nist_sha3(self) -> None:
        self.assertEqual(keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(hashlib.sha3_256(b"").hexdigest(), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        self.assertNotEqual(keccak256(b"").hex(), hashlib.sha3_256(b"").hexdigest())
        self.assertEqual(keccak256(b"transfer(address,uint256)").hex()[:8], "a9059cbb")
        self.assertEqual(keccak256(b"balanceOf(address)").hex()[:8], "70a08231")
        self.assertEqual(keccak256(b"a" * 136).hex(), "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e")
        self.assertEqual(keccak256(b"a" * 137).hex(), "d869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39")

    def test_interface_ids(self) -> None:
        self.assertEqual(interface_id(["isOperator(address,address)", "setOperator(address,bool)"]), "0xe3bc4e65")
        self.assertEqual(rules.ID_OPERATOR, "0xe3bc4e65")
        redeem = ["requestRedeem(uint256,address,address)", "pendingRedeemRequest(uint256,address)", "claimableRedeemRequest(uint256,address)"]
        self.assertEqual(interface_id(redeem), "0x620ee8e4")
        self.assertEqual(rules.ID_REDEEM, "0x620ee8e4")
        deposit = ["requestDeposit(uint256,address,address)", "pendingDepositRequest(uint256,address)", "claimableDepositRequest(uint256,address)"]
        self.assertEqual(interface_id(deposit), "0x3a2f2433")
        self.assertEqual(interface_id(deposit + ["deposit(uint256,address,address)", "mint(uint256,address,address)"]), "0xce3bbe50")
        self.assertEqual(rules.ID_DEPOSIT, "0xce3bbe50")
        self.assertEqual(len(rules.VAULT_FUNCS), 17)
        self.assertEqual(rules.ID_VAULT, "0x2f0a18c5")
        self.assertEqual(interface_id(["share()"]), "0xa8d5fd65")
        self.assertEqual(interface_id(["vault(address)"]), "0xf815c03d")
        self.assertEqual((rules.ID_REQUEST_ONLY, rules.ID_SHARE_ONLY, rules.ID_SHARE_TOKEN), ("0x3a2f2433", "0xa8d5fd65", "0xf815c03d"))

    def test_flavours_and_surface(self) -> None:
        self.assertEqual(check(full_abi()), ("fully-async", []))
        self.assertEqual(check(deposit_abi()), ("async-deposit", []))
        self.assertEqual(check(redeem_abi()), ("async-redeem", []))
        self.assertEqual(check([ASSET, func("deposit", (UINT, ADDR), (UINT,))]), ("sync-4626", []))
        self.assertEqual(check([SHARE]), ("unknown", [("surface", "not-a-vault")]))
        self.assertEqual(check({"abi": full_abi()}), ("fully-async", []))
        self.assertEqual(check(without(deposit_abi(), "claimableDepositRequest")), ("async-deposit", [("surface", "missing-function")]))
        self.assertEqual(check(without(deposit_abi(), "mint")), ("async-deposit", [("surface", "missing-function")]))
        plain_mint = without(deposit_abi(), "mint") + [func("mint", (UINT, ADDR), (UINT,))]
        self.assertEqual(check(plain_mint), ("async-deposit", [("surface", "missing-function")]))
        wrong = without(deposit_abi(), "requestDeposit") + [func("requestDeposit", ("uint128", ADDR, ADDR), (UINT,))]
        self.assertEqual(check(wrong), ("async-deposit", [("surface", "wrong-types")]))
        view = [e for e in deposit_abi() if e.get("name") != "pendingDepositRequest"] + [func("pendingDepositRequest", (UINT, ADDR), (UINT,), "nonpayable")]
        self.assertEqual(check(view), ("async-deposit", [("surface", "wrong-mutability")]))
        pure_op = without(deposit_abi(), "isOperator") + [func("isOperator", (ADDR, ADDR), ("bool",), "pure")]
        self.assertEqual(check(pure_op), ("async-deposit", [("surface", "wrong-mutability")]))
        outputs = without(without(redeem_abi(), "requestRedeem"), "setOperator")
        outputs += [func("requestRedeem", (UINT, ADDR, ADDR), ("uint128",)), func("setOperator", (ADDR, "bool"), ())]
        self.assertEqual(check(outputs), ("async-redeem", [("surface", "wrong-output"), ("surface", "wrong-output")]))
        no_operator = without(without(redeem_abi(), "isOperator"), "setOperator")
        self.assertEqual(check(no_operator), ("async-redeem", [("surface", "missing-function")] * 2))
        extra = full_abi() + [func("requestMint", (UINT, ADDR, ADDR), (UINT,)), func("requestWithdraw", (UINT, ADDR, ADDR), (UINT,))]
        self.assertEqual(check(extra), ("fully-async", [("surface", "nonstandard-request")] * 2))
        self.assertEqual(check([ASSET, func("requestMint", (UINT,), (UINT,))]), ("sync-4626", [("surface", "nonstandard-request")]))
        tup = [{"type": "function", "name": "f", "inputs": [{"name": "t", "type": "tuple[]", "components": [{"name": "a", "type": ADDR}, {"name": "b", "type": "uint8"}]}], "outputs": []}]
        self.assertEqual(load_abi(json.dumps(tup).encode("utf-8")).funcs[0].inputs, ("(address,uint8)[]",))

    def test_events(self) -> None:
        base = [e for e in full_abi() if e["type"] == "function"]
        self.assertEqual(check(base), ("fully-async", [("events", "missing-event")] * 3))
        types = base + [event("DepositRequest", [(ADDR, True), (ADDR, True), (UINT, True), (ADDR, False), (ADDR, False)]), event("RedeemRequest", REQUEST_EVENT), event("OperatorSet", OPERATOR_EVENT)]
        self.assertEqual(check(types), ("fully-async", [("events", "wrong-event-types")]))
        flags = base + [event("DepositRequest", REQUEST_EVENT), event("RedeemRequest", [(ADDR, True), (ADDR, False), (UINT, True), (ADDR, False), (UINT, False)]), event("OperatorSet", [(ADDR, True), (ADDR, True), ("bool", True)])]
        self.assertEqual(check(flags), ("fully-async", [("events", "wrong-event-indexed")] * 2))
        only_operator = good_funcs(rules.OPERATOR_FUNCS + rules.REDEEM_FUNCS) + [event("OperatorSet", OPERATOR_EVENT), event("OperatorSet", [(ADDR, True)])]
        self.assertEqual(check(only_operator), ("async-redeem", [("events", "missing-event")]))
        anon_all = base + [
            event("DepositRequest", REQUEST_EVENT, anonymous=True),
            event("RedeemRequest", REQUEST_EVENT, anonymous=True),
            event("OperatorSet", OPERATOR_EVENT, anonymous=True),
        ]
        self.assertEqual(check(anon_all), ("fully-async", [("events", "anonymous-event")] * 3))
        anon_plus_valid = base + [
            event("DepositRequest", REQUEST_EVENT, anonymous=True),
            {k: v for k, v in event("DepositRequest", REQUEST_EVENT).items() if k != "anonymous"},
            event("RedeemRequest", REQUEST_EVENT),
            event("OperatorSet", OPERATOR_EVENT),
        ]
        self.assertEqual(check(anon_plus_valid), ("fully-async", []))
        self.assertEqual(check([ASSET]), ("sync-4626", []))

    def test_supports_ids(self) -> None:
        entries = full_abi() + [SHARE, ERC165]
        everything = ["0xe3bc4e65", "0xce3bbe50", "0x620ee8e4", "0x2f0a18c5"]
        self.assertEqual(check(entries, everything), ("fully-async", []))
        self.assertEqual(check(entries, ["0xe3bc4e65", "0xce3bbe50", "0x620ee8e4"]), ("fully-async", []))
        self.assertEqual(check(entries, ["0x2f0a18c5", "0xce3bbe50", "0x620ee8e4"]), ("fully-async", []))
        self.assertEqual(check(entries, []), ("fully-async", [("supports", "missing-id")] * 3))
        self.assertEqual(check(entries, ["0xe3bc4e65", "0x620ee8e4"]), ("fully-async", [("supports", "missing-id")]))
        wrong = ["0xe3bc4e65", "0xce3bbe50", "0x620ee8e4", "0x3a2f2433", "0xa8d5fd65"]
        self.assertEqual(check(entries, wrong), ("fully-async", [("supports", "wrong-id")] * 2))
        deposit_only = deposit_abi() + [SHARE, ERC165]
        self.assertEqual(check(deposit_only, ["0xe3bc4e65", "0xce3bbe50"]), ("async-deposit", []))
        self.assertEqual(check(deposit_only, ["0xe3bc4e65", "0xce3bbe50", "0x620ee8e4"]), ("async-deposit", [("supports", "claims-missing-surface")]))
        self.assertEqual(check([ASSET, ERC165], ["0xce3bbe50"]), ("sync-4626", [("supports", "claims-missing-surface")]))
        self.assertEqual(check([ASSET, ERC165], []), ("sync-4626", []))

    def test_share_and_erc165(self) -> None:
        ids = ["0xe3bc4e65", "0xce3bbe50", "0x620ee8e4"]
        self.assertEqual(check(full_abi() + [ERC165], ids), ("fully-async", [("supports", "missing-share")]))
        self.assertEqual(check(full_abi() + [SHARE], ids), ("fully-async", [("supports", "missing-erc165")]))
        wrong_erc165 = func("supportsInterface", ("bytes4",), (), "view")
        self.assertEqual(check(full_abi() + [SHARE, wrong_erc165], ids), ("fully-async", [("supports", "missing-erc165")]))
        self.assertEqual(check([ASSET, ERC165], ["0x2f0a18c5"]), ("sync-4626", [("supports", "missing-share")]))
        token = [func("vault", (ADDR,), (ADDR,), "view")]
        self.assertEqual(check(full_abi() + [SHARE, ERC165], ids, token), ("fully-async", []))
        self.assertEqual(check(full_abi() + [SHARE, ERC165], ids, [func("vault", (ADDR,), (UINT,), "view")]), ("fully-async", [("supports", "missing-vault-lookup")]))
        self.assertEqual(check(full_abi() + [SHARE, ERC165], None, []), ("fully-async", [("supports", "missing-vault-lookup")]))
        self.assertEqual(check(full_abi() + [SHARE, ERC165], None, token), ("fully-async", []))

    def test_input_errors_exit_two(self) -> None:
        def reason(data: bytes) -> str:
            try:
                load_abi(data)
            except InputError as exc:
                return str(exc)
            return ""

        self.assertEqual(reason(b""), "the file is empty")
        self.assertEqual(reason(bytes([255])), "the file is not UTF-8")
        self.assertEqual(reason(b"{"), "the file is not valid JSON with unique keys")
        self.assertEqual(reason(b'[{"a": 1, "a": 2}]'), "the file is not valid JSON with unique keys")
        self.assertEqual(reason(b"[NaN]"), "the file is not valid JSON with unique keys")
        self.assertEqual(reason(b" " * 1000001), "the file is larger than 1,000,000 bytes")
        self.assertEqual(reason(b'{"name": "x"}'), "the ABI must be a JSON array (or an object with an abi array)")
        self.assertEqual(reason(b"[1]"), "abi[0] must be an object")
        self.assertEqual(reason(b'[{"type": "function"}]'), "abi[0] needs a name")
        self.assertEqual(reason(b'[{"name": "f", "inputs": {}}]'), "abi[0]: inputs must be a list of objects")
        self.assertEqual(reason(b'[{"name": "f", "inputs": [{"name": "a"}]}]'), "abi[0] needs a type")
        self.assertEqual(reason(b'[{"name": "f", "inputs": [{"type": "tuple"}]}]'), "abi[0] needs components")
        self.assertEqual(reason(b'[{"type": "constructor", "inputs": []}, {"type": "error", "name": "E"}]'), "")
        good = json.dumps(full_abi()).encode("utf-8")
        code, out, err = run([sample("missing.json")])
        self.assertEqual((code, out, err), (2, "", "error: ABI_JSON: cannot read input" + chr(10)))
        self.assertEqual(run(["-"], b"[1]"), [2, "", "error: ABI_JSON: abi[0] must be an object" + chr(10)])
        self.assertEqual(run([sample("fully_async.json"), "--share-abi", sample("missing.json")]), [2, "", "error: --share-abi: cannot read input" + chr(10)])
        self.assertEqual(run(["-", "--supports", "0xe3bc4e6"], good), [2, "", "error: --supports: each id must be 0x and 8 hex digits" + chr(10)])
        self.assertEqual(run(["-", "--supports", "0xe3bc4e65,zz"], good)[0], 2)
        usage = "error: expected ABI_JSON [--supports IDS] [--share-abi FILE]" + chr(10)
        for args in ([], ["a", "b"], [""], ["--bogus"], ["a", "--supports"], ["a", "--supports", "x", "--supports", "y"], ["--share-abi", "a"], ["a", "--share-abi", ""]):
            with self.subTest(args=args):
                self.assertEqual(run(args), [2, "", usage])

    def test_samples_and_exit_codes(self) -> None:
        tail = "summary: flavour %s, findings %d" + chr(10) + NOTE + chr(10)
        ids = "0xe3bc4e65,0xce3bbe50,0x620ee8e4,0x2f0a18c5"
        self.assertEqual(run([sample("fully_async.json"), "--supports", ids, "--share-abi", sample("share_token.json")]), [0, tail % ("fully-async", 0), ""])
        self.assertEqual(run([sample("sync_vault.json")]), [0, tail % ("sync-4626", 0), ""])
        self.assertEqual(run(["-", "--supports", ids.upper().replace("0X", "0x")], json.dumps(full_abi() + [SHARE, ERC165]).encode("utf-8"))[0], 0)
        code, out, err = run([sample("async_deposit.json"), "--supports", "0xe3bc4e65,0xce3bbe50,0x620ee8e4"])
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out, "supports: claims-missing-surface: 0x620ee8e4 is listed but the ABI has no async redeem flavour" + chr(10) + tail % ("async-deposit", 1))
        code, out, err = run([sample("broken.json"), "--supports", "3a2f2433,0xA8D5FD65", "--share-abi", sample("fully_async.json")])
        self.assertEqual((code, err), (1, ""))
        lines = out.split(chr(10))
        self.assertEqual(lines[0], "surface: wrong-output: setOperator(address,bool) must return bool")
        self.assertIn("surface: wrong-types: requestDeposit(uint256,address,address) is expected but requestDeposit(uint128,address,address) is declared", lines)
        self.assertIn("surface: nonstandard-request: requestMint is not in ERC-7540", lines)
        self.assertIn("events: wrong-event-indexed: DepositRequest must have the flags indexed,indexed,indexed,plain,plain", lines)
        self.assertIn("supports: wrong-id: 0xa8d5fd65 is the id of share() alone", lines)
        self.assertEqual(lines[-3], "summary: flavour fully-async, findings 17")
        self.assertEqual(len(lines), 20)
        self.assertTrue(all(32 <= ord(ch) < 127 for ch in out.replace(chr(10), "")))
        self.assertEqual(run([sample("not_an_abi.json")]), [2, "", "error: ABI_JSON: the ABI must be a JSON array (or an object with an abi array)" + chr(10)])
        odd = [func("requestDeposit", ("caf" + chr(233) + "x" * 80, ADDR, ADDR), (UINT,))]
        text = str(run(["-"], json.dumps(odd).encode("utf-8"))[1])
        self.assertIn("is declared", text)
        self.assertIn("requestDeposit(caf?" + "x" * 41 + "...", text)


if __name__ == "__main__":
    unittest.main()
