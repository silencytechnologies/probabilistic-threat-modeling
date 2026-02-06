"""
Stochastic STRIDE: A probabilistic evolution of the classic STRIDE framework,
designed to assess and quantify the risk profile of AI agents based on their
configuration, capabilities, and runtime context.

By modeling the attack surface as a dynamic probability distribution across
STRIDE categories, this approach provides a nuanced understanding of potential
threats in complex agentic systems.
"""

import sys
from typing import Dict

from threat_models.stochastic_stride import StochasticSTRIDE

from playbooks.foundation import print_risk_profile, print_section, scenarios


def run_stochastic_stride() -> None:
    """
    Executes the Stochastic STRIDE analysis on predefined
    agent scenarios and prints formatted risk profiles.
    """
    out = sys.stdout.write
    engine = StochasticSTRIDE()

    print_section("Stochastic STRIDE — Agent Risk Profiling Examples")
    for label, state in scenarios:
        profile: Dict[str, float] = engine.analyze(state)
        print_risk_profile(label, profile)

    out(f"\n{'=' * 55}\n")
    out("  Comparative Summary (highest risk per scenario)\n")
    out(f"{'=' * 55}\n")
    for label, state in scenarios:
        profile = engine.analyze(state)
        worst: str = max(profile, key=profile.get)
        out(f"  {label:<45s} {worst}: {profile[worst]:.2%}\n")


__all__ = ["run_stochastic_stride"]
