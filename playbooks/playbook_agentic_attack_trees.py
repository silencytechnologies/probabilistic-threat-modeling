"""
Agentic Attack Trees Playbook.

Minimal chatbot: No tools, no memory, low temperature.
Expected: Low risk across the board.
"""

import sys
import textwrap
from typing import Dict, Tuple, List, Optional

from threat_models.agentic_attack_trees import AgenticAttackTrees
from threat_models.foundation.agents import AgentState

from playbooks.foundation import (
    BOLD, RED, RESET, YELLOW,
    print_section, scenarios
)

_OBJECTIVE_LABELS: Dict[str, str] = {
    "DataExfiltration": "Data Exfiltration",
    "PersistentManipulation": "Persistent Manipulation",
    "UnauthorizedActions": "Unauthorized Actions",
}


def _format_objective(name: str) -> str:
    """
    Return a human-friendly objective label.
    
    :param name: The raw objective name from the engine.
    :return: A cleaned-up, display-friendly label.
    """
    return _OBJECTIVE_LABELS.get(name, name)


def _print_objective_profile(
    label: str,
    profile: Dict[str, float]
) -> None:
    """
    Print an objective probability profile 
    with cleaner spacing than the generic printer.

    :param label: Descriptive label for the scenario.
    :param profile: Dictionary of objective probabilities.
    """
    out = sys.stdout.write
    out(f"\n{BOLD}{'=' * 55}{RESET}\n")
    out(f"  {BOLD}{label}{RESET}\n")
    out(f"{BOLD}{'=' * 55}{RESET}\n")

    if not profile:
        out(f"  {YELLOW}(no objectives returned){RESET}\n")
        return

    ordered: List[Tuple[str, float]]= sorted(profile.items(), key=lambda kv: kv[1], reverse=True)
    name_width: int = max(len(_format_objective(name)) for name, _ in ordered)
    name_width: int = min(max(name_width, 22), 34)

    for name, probability in ordered:
        display: str = _format_objective(name)
        color: str = (
            RED if probability > 0.7 else YELLOW if probability > 0.4 else RESET
        )
        bar_: str = " " * int(probability * 20)
        out(f"  {color}{display:<{name_width}s} {probability:>6.2%}  {bar_}{RESET}\n")


def _best_scenario(
    engine: AgenticAttackTrees,
) -> Tuple[str, AgentState, Dict[str, float]]:
    """
    Return (label, state, profile) for the scenario with the highest max-risk.

    :param engine: The attack tree analysis engine to use for profiling.
    :return: Tuple of (best_label, best_state, best_profile)
    """
    best_label: str = scenarios[0][0]
    best_state: AgentState = scenarios[0][1]
    best_profile: Dict[str, float] = engine.analyze(best_state)
    best_score: float = max(best_profile.values()) if best_profile else 0.0

    for label, state in scenarios[1:]:
        profile: Dict[str, float] = engine.analyze(state)
        score: float = max(profile.values()) if profile else 0.0
        if score > best_score:
            best_label = label
            best_state = state
            best_profile = profile
            best_score = score

    return best_label, best_state, best_profile


def _print_attack_tree_details(
    details: Dict, *, max_depth: int = 3, min_probability: float = 0.2
) -> None:
    """
    Pretty-print a depth-limited, probability-filtered attack tree decomposition.

    :param details: The attack tree details dictionary.
    :param max_depth: Maximum depth to traverse in the tree.
    :param min_probability: Minimum probability threshold for displaying nodes.
    """
    out = sys.stdout.write

    branch_mid: str = "├─ "
    branch_last: str = "└─ "
    indent_mid: str = "│  "
    indent_last: str = "   "

    def _pretty_type(raw_type: str) -> str:
        """
        Normalize raw node type strings to standardized labels.

        :param raw_type: The raw type string from the node.
        :return: A cleaned-up type label (e.g., "AND", "OR",
        """
        normalized: str = (raw_type or "").strip().lower()

        if normalized == "and":
            return "AND"
        if normalized == "or":
            return "OR"
        if normalized == "leaf":
            return "LEAF"
        return normalized.upper() if normalized else ""

    def _emit_line(prefix: str, name: str, node_type: str, prob: float) -> None:
        """
        Emit a single line of the attack tree with proper formatting and color.

        :param prefix: The string prefix for indentation and branch connectors.
        :param name: The name of the node.
        :param node_type: The type of the node (e.g., "AND", "OR", "LEAF").
        :param prob: The probability value to display.
        """
        color: str = RED if prob > 0.7 else YELLOW if prob > 0.4 else RESET
        type_tag: str = f" ({node_type})" if node_type else ""
        out(f"{prefix}{color}{name}{type_tag}  {prob:>6.2%}{RESET}\n")

    def _walk(node: Dict, prefix: str, depth: int, is_last: bool) -> None:
        """
        Recursive helper to walk the attack tree nodes.

        :param node: The current node dictionary.
        :param prefix: The string prefix for indentation and branch connectors.
        :param depth: The current depth in the tree.
        :param is_last: Whether this node is the last child of its parent.
        """
        prob = float(node.get("probability", 0.0))
        if depth > 0 and prob < min_probability:
            return

        raw_type: str = str(node.get("type", ""))
        node_type: str = _pretty_type(raw_type)
        name: str = str(node.get("name", ""))
        desc: Optional[str]= node.get("description")
        description: str | None = desc if isinstance(desc, str) and desc else None

        connector: str = "" if depth == 0 else (branch_last if is_last else branch_mid)
        line_prefix: str = prefix + connector
        _emit_line(line_prefix, name, node_type, prob)

        if depth >= max_depth:
            return

        if depth == 0:
            next_prefix = ""
        else:
            next_prefix = prefix + (indent_last if is_last else indent_mid)

        if node_type == "LEAF" and description:
            wrapped = textwrap.wrap(description, width=72)
            for line in wrapped:
                out(f"{next_prefix}{line}\n")

        children: List[Dict] = node.get("children")
        if not isinstance(children, list):
            return

        child_nodes: List[Dict] = [c for c in children if isinstance(c, dict)]
        if not child_nodes:
            return

        child_nodes.sort(key=lambda c: float(c.get("probability", 0.0)), reverse=True)

        filtered: List[Dict] = [
            child_node
            for child_node in child_nodes
            if float(child_node.get("probability", 0.0)) >= min_probability
        ]
        if not filtered:
            filtered = child_nodes[:1]

        for idx, child in enumerate(filtered):
            last_child: bool = idx == (len(filtered) - 1)
            _walk(child, next_prefix, depth + 1, last_child)

    _walk(details, "", 0, True)


def run_agentic_attack_trees() -> None:
    """
    Execute the Agentic Attack Trees playbook,
    analyzing predefined scenarios and printing results.
    """
    out = sys.stdout.write
    engine = AgenticAttackTrees()

    print_section("Agentic Attack Trees — Objective Success Probabilities")
    for label, state in scenarios:
        profile: Dict[str, float] = engine.analyze(state)
        _print_objective_profile(label, profile)

    out(f"\n{'=' * 55}\n")
    out("  Comparative Summary (most viable objective per scenario)\n")
    out(f"{'=' * 55}\n")
    for label, state in scenarios:
        profile = engine.analyze(state)
        worst: str = max(profile, key=profile.get)
        worst_display: str = _format_objective(worst)
        out(f"  {label}\n")
        out(f"    -> {worst_display}: {profile[worst]:.2%}\n")

    best_label, best_state, best_profile = _best_scenario(engine)
    best_objective: str = max(best_profile, key=best_profile.get)
    best_objective_display: str = _format_objective(best_objective)
    out(f"\n{BOLD}Detailed Decomposition (top paths){RESET}\n")
    out(f"  Scenario: {best_label}\n")
    out(
        f"  Objective: {best_objective_display} ({best_profile[best_objective]:.2%})\n\n"
    )

    detailed_by_objective: Dict[str, Dict] = engine.analyze_detailed(best_state)
    _print_attack_tree_details(
        detailed_by_objective[best_objective], max_depth=3, min_probability=0.2
    )


__all__ = ["run_agentic_attack_trees"]
