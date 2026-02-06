"""Agentic Attack Trees: Structured modeling of AI attack paths."""
from enum import Enum
from dataclasses import dataclass, field
from typing import Callable, List, Union

from threat_models.foundation.agents import AgentState


class GateType(Enum):
    """
    Logical composition of child node probabilities.

    :cvar AND: All children must succeed. P = product(children).
    :cvar OR: Any child suffices. P = 1 - product(1 - child for child in children).
    """

    AND = "and"
    OR = "or"


@dataclass
class AttackLeaf:
    """
    Atomic attack condition with a probability derived from agent state.

    Represents a single prerequisite or condition in an attack path.
    Binary conditions (e.g., "has internet access") return 0.0 or 1.0.
    Probabilistic conditions (e.g., "instruction drift") return continuous values.

    :param name: Short identifier for this condition.
    :param description: What this condition represents in the attack path.
    :param probability_fn: Callable that takes AgentState, returns P(condition) 0.0-1.0.
    """

    name: str
    description: str
    probability_fn: Callable[[AgentState], float]


@dataclass
class AttackGate:
    """
    Composite node combining children via AND/OR logic.

    AND gates model conditions that must all hold simultaneously.
    OR gates model alternative attack paths where any single success suffices.

    :param name: Short identifier for this gate.
    :param gate_type: AND (all must succeed) or OR (any suffices).
    :param children: Ordered list of child nodes (gates or leaves).
    """

    name: str
    gate_type: GateType
    children: List[Union["AttackGate", AttackLeaf]] = field(default_factory=list)


__all__ = [
    "GateType",
    "AttackLeaf",
    "AttackGate",
]
