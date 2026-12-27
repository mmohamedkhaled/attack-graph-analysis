# SPDX-FileCopyrightText: 2026 Mohamed Khaled <mohamedabdelfatah572@aucegypt.edu>
# SPDX-License-Identifier: MIT

"""Words used in the reports (optional).

The package is about security, and ``"security"`` is the default. A graph can set
``"kind"`` to another code in :data:`NETWORK_KINDS`, and the report then uses the
words of that field, such as "junction" and "route" for a road network. The
analysis and the score are the same for every kind.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class NetworkKind:
    """Vocabulary and framing for one category of modelled network.

    Every field is a short human phrase used to phrase findings so they read
    naturally for the domain. The underlying analysis is identical for all
    kinds; only the words change.
    """

    code: str             # short id used in JSON ("security", "transport", ...)
    name: str             # display name ("IT / Cyber Attack Network")
    vertex_term: str      # what a node represents ("host / vulnerability")
    source_term: str      # what the source represents ("threat entry point")
    target_term: str      # what the target represents ("critical asset")
    weight_term: str      # what an edge weight represents ("exploit cost")
    traverse_verb: str    # moving along an edge ("compromise", "reach")
    mitigate_verb: str    # defending a node ("patch", "close", "isolate")
    mitigating: str       # present participle of mitigate ("patching")
    path_term: str        # an s-t path ("attack path", "route")
    threat_term: str      # who travels the path ("attacker", "threat", "flow")


#: Registry of built-in domains. Add a row here to support a new network type.
NETWORK_KINDS: Dict[str, NetworkKind] = {
    "security": NetworkKind(
        code="security",
        name="IT / Cyber Attack Network",
        vertex_term="host / vulnerability",
        source_term="attacker entry point",
        target_term="protected asset",
        weight_term="exploit cost",
        traverse_verb="compromise",
        mitigate_verb="patch",
        mitigating="patching",
        path_term="attack path",
        threat_term="attacker",
    ),
    "transport": NetworkKind(
        code="transport",
        name="Transportation / Routing Network",
        vertex_term="junction / intersection",
        source_term="origin",
        target_term="destination",
        weight_term="travel distance / time",
        traverse_verb="traverse",
        mitigate_verb="close",
        mitigating="closing",
        path_term="route",
        threat_term="flow",
    ),
    "supply-chain": NetworkKind(
        code="supply-chain",
        name="Supply Chain / Logistics Network",
        vertex_term="facility / node",
        source_term="supplier origin",
        target_term="critical destination",
        weight_term="shipment cost / lead-time",
        traverse_verb="supply",
        mitigate_verb="disrupt",
        mitigating="disrupting",
        path_term="supply route",
        threat_term="flow",
    ),
    "social": NetworkKind(
        code="social",
        name="Social / Influence Network",
        vertex_term="person / actor",
        source_term="source individual",
        target_term="key person",
        weight_term="influence resistance",
        traverse_verb="influence",
        mitigate_verb="isolate",
        mitigating="isolating",
        path_term="influence chain",
        threat_term="influence",
    ),
}


def get_kind(code: str) -> NetworkKind:
    """Return the :class:`NetworkKind` for ``code`` (defaults to security).

    An unknown code falls back to the cyber-security vocabulary rather than
    raising, so user-authored configs never hard-crash the engine.
    """
    return NETWORK_KINDS.get(code, NETWORK_KINDS["security"])
