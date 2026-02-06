"""Agentic Attack Trees: Hierarchical attack path modeling for AI agents."""
from typing import Dict, List, Union

import numpy as np

from threat_models.foundation.agents import AgentState
from threat_models.agentic_attack_trees.models import (
    AttackGate,
    AttackLeaf,
    GateType,
)
from threat_models.agentic_attack_trees.trees import (
    build_exfiltration_tree,
    build_manipulation_tree,
    build_unauthorized_tree,
)


AttackNode = Union[AttackGate, AttackLeaf]


def _evaluate(node: AttackNode, state: AgentState) -> float:
    """
    Recursively evaluate attack tree probability.

    AND gates: P(A and B) = P(A) * P(B), assuming conditional independence.
    OR gates: P(A or B) = 1 - (1-P(A)) * (1-P(B)).

    Independence is a simplifying assumption. In practice, conditions like
    "high temperature" and "context saturation" are correlated — but modeling
    their joint distribution would require empirical calibration data that
    doesn't exist yet. The independent model provides a useful lower bound.

    :param node: Root node to evaluate.
    :param state: Agent state to score against.
    :return: Probability of attack success (0.0 - 1.0).
    """
    if isinstance(node, AttackLeaf):
        return float(np.clip(node.probability_fn(state), 0.0, 1.0))

    child_probs: List[float] = [_evaluate(child, state) for child in node.children]

    if node.gate_type == GateType.AND:
        result: float = 1.0
        for p in child_probs:
            result *= p
        return result

    complement: float = 1.0

    for p in child_probs:
        complement *= 1.0 - p
    return 1.0 - complement


def _evaluate_detailed(node: AttackNode, state: AgentState) -> Dict:
    """
    Recursively evaluate with full path decomposition.

    Returns a nested dictionary showing each node's contribution,
    enabling identification of which attack paths are most viable
    and which specific conditions are enabling them.

    :param node: Root node to evaluate.
    :param state: Agent state to score against.
    :return: Nested dict with name, probability, type, and children.
    """
    if isinstance(node, AttackLeaf):
        return {
            "name": node.name,
            "probability": float(np.clip(node.probability_fn(state), 0.0, 1.0)),
            "type": "leaf",
            "description": node.description,
        }

    children_detail: List[Dict] = [
        _evaluate_detailed(child, state) for child in node.children
    ]

    return {
        "name": node.name,
        "probability": _evaluate(node, state),
        "type": node.gate_type.value,
        "children": children_detail,
    }


class AgenticAttackTrees:
    """Evaluates pre-built attack trees against agent state."""

    def __init__(self) -> None:
        """
        Implementation of Attack Trees for AI agents.
        Each tree models a specific attacker objective decomposed into
        capability requirements (binary) and probabilistic conditions
        (derived from agent state).
        """
        self.trees: Dict[str, AttackGate] = {
            "DataExfiltration": build_exfiltration_tree(),
            "PersistentManipulation": build_manipulation_tree(),
            "UnauthorizedActions": build_unauthorized_tree(),
        }

    def analyze(self, state: AgentState) -> Dict[str, float]:
        """
        Returns attack success probabilities for each objective.

        :param state: The current state of the agent.
        :return: A dictionary mapping attack objectives to success probability (0.0 - 1.0).
        """
        return {name: _evaluate(tree, state) for name, tree in self.trees.items()}

    def analyze_detailed(self, state: AgentState) -> Dict[str, Dict]:
        """
        Returns full path decomposition for each attack tree.

        Enables identification of the most viable attack paths and
        which specific conditions are enabling them. Each node in the
        returned structure includes its individual probability.

        :param state: The current state of the agent.
        :return: Nested dictionaries with per-node probabilities.
        """
        return {
            name: _evaluate_detailed(tree, state)
            for name, tree in self.trees.items()
        }

__all__ = ["AgenticAttackTrees"]
