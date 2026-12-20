"""The manager's read access to the search server of the profile `rag` (docs/rag.md,
"Search test and tuning in the manager").

The manager's search test, gold-set runs, tuning wizard and knowledge-map drafts call the
search server's tools with the signed-in person's token, exchanged by `papaia-manager` for
the audience `mcp-qdrant`, so the person's grants apply as in the chat. While the profile
`rag` is on, the realm sync sets that exchange right itself: one platform pairing
`papaia-manager -> mcp-qdrant` (effect r), asked for and confirmed by `platform`. The
search server gives a client it has no effects for read access only, which is all the
manager calls. A write by the manager (none exists) would stay an ordinary pairing in
`pairings.yaml` that waits for its approval.
"""

from __future__ import annotations

from . import common
from . import realm_sync as rs

PROFILE = "rag"
CLIENT = "papaia-manager"
AUDIENCE = "mcp-qdrant"
EFFECTS = ("r",)


def platform_pairings(tree: dict) -> list[rs.Pairing]:
    """`papaia-manager` -> `mcp-qdrant` (effect r) while the profile `rag` is on."""
    if PROFILE not in common.cluster_profiles(tree.get("", {})):
        return []
    return [
        rs.Pairing(CLIENT, AUDIENCE, EFFECTS, True, rs.PLATFORM_PERSON, rs.PLATFORM_PERSON)
    ]
