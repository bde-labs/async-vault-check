import sys
from typing import Dict, List, Optional

from .checks import evaluate
from .model import Abi, InputError, load_abi
from .rules import MAX_BYTES, NOTE

USAGE = "error: expected ABI_JSON [--supports IDS] [--share-abi FILE]"
HEX = "0123456789abcdef"


def read(path: str) -> bytes:
    try:
        if path == "-":
            data: bytes = sys.stdin.buffer.read(MAX_BYTES + 1)
        else:
            with open(path, "rb") as fh:
                data = fh.read(MAX_BYTES + 1)
    except OSError:
        raise InputError("cannot read input")
    return data


def parse_ids(text: str) -> List[str]:
    out: List[str] = []
    for item in text.split(","):
        digits = item.strip().lower()
        if digits.startswith("0x"):
            digits = digits[2:]
        if len(digits) != 8 or not all(ch in HEX for ch in digits):
            raise InputError("each id must be 0x and 8 hex digits")
        out.append("0x" + digits)
    return out


def parse_args(argv: List[str]) -> Optional[Dict[str, str]]:
    got: Dict[str, str] = {}
    i = 0
    while i < len(argv):
        item = argv[i]
        if item in ("--supports", "--share-abi"):
            if item in got or i + 1 >= len(argv) or argv[i + 1] == "":
                return None
            got[item] = argv[i + 1]
            i += 2
        elif item == "" or item.startswith("--") or "abi" in got:
            return None
        else:
            got["abi"] = item
            i += 1
    return got if "abi" in got else None


def main(argv: List[str]) -> int:
    args = parse_args(argv)
    if args is None:
        sys.stderr.write(USAGE + chr(10))
        return 2
    label = "ABI_JSON"
    try:
        abi = load_abi(read(args["abi"]))
        share: Optional[Abi] = None
        if "--share-abi" in args:
            label = "--share-abi"
            share = load_abi(read(args[label]))
        ids: Optional[List[str]] = None
        if "--supports" in args:
            label = "--supports"
            ids = parse_ids(args[label])
    except InputError as exc:
        sys.stderr.write("error: %s: %s" % (label, exc) + chr(10))
        return 2
    flavour, found = evaluate(abi, ids, share)
    lines = ["%s: %s: %s" % item for item in found]
    lines.append("summary: flavour %s, findings %d" % (flavour, len(found)))
    lines.append(NOTE)
    sys.stdout.write("".join(x + chr(10) for x in lines))
    return 1 if found else 0


def main_cli() -> int:
    return main(sys.argv[1:])
