"""Stellar Consensus Protocol validation toolkit.

Implements federated Byzantine agreement as specified in Mazieres,
*The Stellar Consensus Protocol: A Federated Model for Internet-level
Consensus*, draft of February 25, 2016.
"""

from scp.types import (
    INF,
    Ballot,
    NodeId,
    Phase,
    SlotId,
    Value,
    NULL_BALLOT,
)
from scp.quorum import FBAS, QuorumSet
from scp.validate import Analysis, analyze

__all__ = [
    "INF",
    "Analysis",
    "Ballot",
    "FBAS",
    "NodeId",
    "NULL_BALLOT",
    "Phase",
    "QuorumSet",
    "SlotId",
    "Value",
    "analyze",
]

__version__ = "0.1.0"
