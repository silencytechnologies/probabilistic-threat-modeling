"""
Probabilistic DREAD playbook: runs the Probabilistic DREAD analysis
on a set of predefined scenarios and prints the results in a formatted manner.
"""

import sys
from typing import Dict

from threat_models.probabilistic_dread import ProbabilisticDREAD

from playbooks.foundation import (
    print_risk_profile, print_section,
    scenarios
)


def run_probabilistic_dread() -> None:
    """
    Execute the Probabilistic DREAD analysis
    on predefined scenarios and print results.
    Expected: Low risk across the board.
    """
    out = sys.stdout.write
    engine = ProbabilisticDREAD()

    print_section("Probabilistic DREAD — Severity Matrix")
    for label, state in scenarios:
        scores: Dict[str, float] = engine.analyze(state)
        print_risk_profile(label, scores)

    out(f"\n{'=' * 55}\n")
    out("  Comparative Summary (composite + worst dimension)\n")
    out(f"{'=' * 55}\n")
    for label, state in scenarios:
        scores = engine.analyze(state)
        composite: float = float(scores.get("DREAD_Composite", 0.0))
        dims: Dict[str, float] = {
            k: v for k, v in scores.items() if k != "DREAD_Composite"
        }
        worst_dim: str = max(dims, key=dims.get)
        out(
            f"  {label:<45s} Composite: {composite:.2%}  "\
                f"Worst: {worst_dim} ({dims[worst_dim]:.2%})\n"
        )


__all__ = ["run_probabilistic_dread"]
