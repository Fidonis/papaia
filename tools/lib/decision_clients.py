"""Clients that may ask for the right to decide approvals: the manifest key
`decision_clients[]`.

An add-on whose approvals need a token with a scope of their own names the sign-in clients
that may ask for that scope:

    decision_clients: [flow-console]

`papaia-ctl realm sync` creates the scope `<module>:approval.decide` (`flow:approval.decide`
for `papaia-flow`) and gives it to exactly these clients as an optional scope: a token
carries it only where the client asks for it, so the client can ask per decision and leave
it out of its session. The scope adds nothing else to a token, no audience, role or claim.
Every other client loses it, and it goes once no installed add-on declares it.

The scope names the act, not the person: whether a person may decide stays the add-on's own
check. The add-on names clients only, never the scope, so it can ask for no other one.

An older core ignores the key. This module checks the declaration; a client has to be a
confidential sign-in client the add-on owns in the names register, and not one that holds
delegations: that one acts while the person is away.
"""

from __future__ import annotations

from . import client_addresses as ca

KEY = "decision_clients"
MAX_ENTRIES = 8
SUFFIX = ":approval.decide"
_PREFIX = "papaia-"


class DecisionClientError(ValueError):
    """A declaration that is refused; the message names the entry and the reason."""


def scope_name(module: str) -> str:
    """The scope of the module's approvals: its short name before SUFFIX."""
    return module.removeprefix(_PREFIX) + SUFFIX


def is_decision_scope(name: str) -> bool:
    return name.endswith(SUFFIX) and name != SUFFIX


def parse(value: object) -> list[str]:
    """The declared clients in manifest order."""
    if not isinstance(value, list):
        raise DecisionClientError(f"{KEY} must be a list of client names")
    if len(value) > MAX_ENTRIES:
        raise DecisionClientError(f"{KEY} may have at most {MAX_ENTRIES} entries")
    found: list[str] = []
    for index, client in enumerate(value):
        if not isinstance(client, str) or not client or len(client) > 64:
            raise DecisionClientError(f"{KEY}[{index}] must be a client name")
        if client in found:
            raise DecisionClientError(f"{KEY}[{index}]: {client} is declared twice")
        found.append(client)
    return found


def check_owner(clients: list[str], owner: str, register=None) -> None:
    """Every client is a registered confidential sign-in client the module `owner` may
    declare: not one of the core or of another module, not a public, bearer-only or
    exchange-only one and not a delegation holder."""
    from . import realm_sync as rs  # it imports this module

    for index, client in enumerate(clients):
        problem = ca.sign_in_client_problem(client, owner, register)
        if not problem and client in rs.HOLDER_CLIENTS:
            problem = f"{client} holds delegations and acts without the person; it decides nothing"
        if problem:
            raise DecisionClientError(f"{KEY}[{index}] ({client}): {problem}")


def check_manifest(manifest: dict, name: str) -> None:
    """The declaration of an add-on's manifest; without the key there is nothing to check."""
    if manifest.get(KEY) is None:
        return
    declared = manifest.get("name")
    owner = declared if isinstance(declared, str) and declared else name
    check_owner(parse(manifest[KEY]), owner)
