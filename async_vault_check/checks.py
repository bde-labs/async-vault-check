from typing import List, Optional, Tuple

from .model import Abi, Func
from .rules import (
    DEPOSIT_FUNCS,
    EVENTS,
    ID_DEPOSIT,
    ID_OPERATOR,
    ID_REDEEM,
    ID_REQUEST_ONLY,
    ID_SHARE_ONLY,
    ID_VAULT,
    NONSTANDARD,
    OPERATOR_FUNCS,
    REDEEM_FUNCS,
    SHARE_ONLY,
    SUPPORTS_INTERFACE,
    VAULT_LOOKUP,
    Shape,
    signature,
)

Finding = Tuple[str, str, str]


def show(text: str) -> str:
    """Printable ASCII only, at most 60 characters, so output never carries odd file text."""
    out = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in text[:60])
    return out + ("..." if len(text) > 60 else "")


def declared(abi: Abi, name: str) -> List[Func]:
    return [f for f in abi.funcs if f.name == name]


def has_exact(abi: Abi, shape: Shape) -> bool:
    return any(f.inputs == shape[1] for f in declared(abi, shape[0]))


def check_shape(abi: Abi, shape: Shape, found: List[Finding]) -> None:
    name, inputs, outputs, mutability = shape
    want = signature(name, inputs)
    exact = [f for f in declared(abi, name) if f.inputs == inputs]
    if not exact:
        near = [f for f in declared(abi, name) if len(f.inputs) == len(inputs)]
        if near:
            found.append(("surface", "wrong-types", "%s is expected but %s is declared" % (want, show(signature(name, near[0].inputs)))))
        else:
            found.append(("surface", "missing-function", "%s is not declared" % want))
        return
    func = exact[0]
    if mutability != "" and func.mutability != mutability:
        found.append(("surface", "wrong-mutability", "%s must be %s" % (want, mutability)))
    if outputs and func.outputs != outputs:
        found.append(("surface", "wrong-output", "%s must return %s" % (want, ",".join(outputs))))


def flavour_of(abi: Abi) -> str:
    deposit, redeem = bool(declared(abi, "requestDeposit")), bool(declared(abi, "requestRedeem"))
    if deposit and redeem:
        return "fully-async"
    if deposit:
        return "async-deposit"
    if redeem:
        return "async-redeem"
    if declared(abi, "asset"):
        return "sync-4626"
    return "unknown"


def surface(abi: Abi, flavour: str, found: List[Finding]) -> None:
    if flavour == "unknown":
        found.append(("surface", "not-a-vault", "there is no request function and no asset()"))
    if flavour not in ("sync-4626", "unknown"):
        for shape in OPERATOR_FUNCS:
            check_shape(abi, shape, found)
        if flavour in ("fully-async", "async-deposit"):
            for shape in DEPOSIT_FUNCS:
                check_shape(abi, shape, found)
        if flavour in ("fully-async", "async-redeem"):
            for shape in REDEEM_FUNCS:
                check_shape(abi, shape, found)
    for name in NONSTANDARD:
        if declared(abi, name):
            found.append(("surface", "nonstandard-request", "%s is not in ERC-7540" % name))


def events(abi: Abi, flavour: str, found: List[Finding]) -> None:
    if flavour in ("sync-4626", "unknown"):
        return
    wanted = ["OperatorSet"]
    if flavour in ("fully-async", "async-deposit"):
        wanted.append("DepositRequest")
    if flavour in ("fully-async", "async-redeem"):
        wanted.append("RedeemRequest")
    for name in wanted:
        shape = EVENTS[name]
        seen = [e for e in abi.events if e.name == name]
        if not seen:
            found.append(("events", "missing-event", "%s is not declared" % name))
        elif not any(e.params == shape and not e.anonymous for e in seen):
            if any(e.params == shape for e in seen):
                found.append(("events", "anonymous-event", "%s must not be anonymous" % name))
            else:
                first = seen[0].params
                if [p[0] for p in first] != [p[0] for p in shape]:
                    found.append(("events", "wrong-event-types", "%s must have the types %s" % (name, ",".join(p[0] for p in shape))))
                else:
                    flags = ",".join("indexed" if p[1] else "plain" for p in shape)
                    found.append(("events", "wrong-event-indexed", "%s must have the flags %s" % (name, flags)))


def supports(abi: Abi, flavour: str, ids: List[str], found: List[Finding]) -> None:
    is_async = flavour in ("fully-async", "async-deposit", "async-redeem")
    if is_async and ID_OPERATOR not in ids and ID_VAULT not in ids:
        found.append(("supports", "missing-id", "an async vault must list %s or %s" % (ID_OPERATOR, ID_VAULT)))
    deposit = flavour in ("fully-async", "async-deposit")
    redeem = flavour in ("fully-async", "async-redeem")
    for flag, value, label in ((deposit, ID_DEPOSIT, "async deposit"), (redeem, ID_REDEEM, "async redeem")):
        if flag and value not in ids:
            found.append(("supports", "missing-id", "an %s vault must list %s" % (label, value)))
        if not flag and value in ids:
            found.append(("supports", "claims-missing-surface", "%s is listed but the ABI has no %s flavour" % (value, label)))
    for wrong, text in ((ID_REQUEST_ONLY, "the three deposit-request functions alone"), (ID_SHARE_ONLY, "share() alone")):
        if wrong in ids:
            found.append(("supports", "wrong-id", "%s is the id of %s" % (wrong, text)))
    if (is_async or ID_VAULT in ids) and not has_exact(abi, SHARE_ONLY):
        found.append(("supports", "missing-share", "share() is not declared"))
    erc165 = [f for f in declared(abi, SUPPORTS_INTERFACE[0]) if f.inputs == SUPPORTS_INTERFACE[1] and f.outputs == SUPPORTS_INTERFACE[2]]
    if not erc165:
        found.append(("supports", "missing-erc165", "supportsInterface(bytes4) returns (bool) is not declared"))


def share_token(share: Abi, found: List[Finding]) -> None:
    lookups = [f for f in declared(share, VAULT_LOOKUP[0]) if f.inputs == VAULT_LOOKUP[1] and f.outputs == VAULT_LOOKUP[2]]
    if not lookups:
        found.append(("supports", "missing-vault-lookup", "the share token must declare vault(address) returns (address)"))


def evaluate(abi: Abi, ids: Optional[List[str]], share: Optional[Abi]) -> Tuple[str, List[Finding]]:
    found: List[Finding] = []
    flavour = flavour_of(abi)
    surface(abi, flavour, found)
    events(abi, flavour, found)
    if ids is not None:
        supports(abi, flavour, ids, found)
    if share is not None:
        share_token(share, found)
    return flavour, found
