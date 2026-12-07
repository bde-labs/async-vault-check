import json
from typing import Any, Dict, List, Optional, Tuple

from .rules import MAX_BYTES


class InputError(Exception):
    pass


class Func:
    def __init__(self, name: str, inputs: Tuple[str, ...], outputs: Tuple[str, ...], mutability: str) -> None:
        self.name = name
        self.inputs = inputs
        self.outputs = outputs
        self.mutability = mutability


class Event:
    def __init__(self, name: str, params: List[Tuple[str, bool]], anonymous: bool = False) -> None:
        self.name = name
        self.params = params
        self.anonymous = anonymous


class Abi:
    def __init__(self, funcs: List[Func], events: List[Event]) -> None:
        self.funcs = funcs
        self.events = events


def unique_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("repeated key")
        out[key] = value
    return out


def refuse_constant(name: str) -> Any:
    raise ValueError("not a JSON value")


def canonical(item: Dict[str, Any], where: str, depth: int) -> str:
    """The canonical type text used for selectors: a tuple becomes (a,b) and keeps its array suffix."""
    kind = item.get("type")
    if not isinstance(kind, str) or kind == "":
        raise InputError(where + " needs a type")
    if not kind.startswith("tuple"):
        return kind
    parts = item.get("components")
    if not isinstance(parts, list) or depth >= 8:
        raise InputError(where + " needs components")
    inner = []
    for i, part in enumerate(parts):
        if not isinstance(part, dict):
            raise InputError(where + " has a component that is not an object")
        inner.append(canonical(part, where, depth + 1))
    return "(" + ",".join(inner) + ")" + kind[5:]


def type_list(entry: Dict[str, Any], key: str, where: str) -> List[Dict[str, Any]]:
    items = entry.get(key, [])
    if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
        raise InputError("%s: %s must be a list of objects" % (where, key))
    return items


def load_abi(data: bytes) -> Abi:
    if len(data) > MAX_BYTES:
        raise InputError("the file is larger than 1,000,000 bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("the file is not UTF-8")
    if text.strip() == "":
        raise InputError("the file is empty")
    try:
        top = json.loads(text, object_pairs_hook=unique_pairs, parse_constant=refuse_constant)
    except (ValueError, RecursionError):
        raise InputError("the file is not valid JSON with unique keys")
    if isinstance(top, dict) and "abi" in top:
        top = top["abi"]
    if not isinstance(top, list):
        raise InputError("the ABI must be a JSON array (or an object with an abi array)")
    funcs: List[Func] = []
    events: List[Event] = []
    for i, entry in enumerate(top):
        where = "abi[%d]" % i
        if not isinstance(entry, dict):
            raise InputError(where + " must be an object")
        kind: Optional[Any] = entry.get("type", "function")
        if kind not in ("function", "event"):
            continue
        name = entry.get("name")
        if not isinstance(name, str) or name == "":
            raise InputError(where + " needs a name")
        inputs = type_list(entry, "inputs", where)
        types = tuple(canonical(x, where, 0) for x in inputs)
        if kind == "event":
            events.append(Event(name, [(types[k], inputs[k].get("indexed") is True) for k in range(len(types))], entry.get("anonymous") is True))
            continue
        outputs = tuple(canonical(x, where, 0) for x in type_list(entry, "outputs", where))
        mutability = entry.get("stateMutability")
        funcs.append(Func(name, types, outputs, mutability if isinstance(mutability, str) else ""))
    return Abi(funcs, events)
