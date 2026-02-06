"""
This module serves as the main entry point for executing
all playbook examples sequentially.
"""

from playbooks.playbook_agentic_attack_trees import run_agentic_attack_trees
from playbooks.playbook_probabilistic_dread import run_probabilistic_dread
from playbooks.playbook_stochastic_stride import run_stochastic_stride


def main() -> None:
    """
    Executes all playbook examples sequentially.
    demonstrating the application of probabilistic
    threat modeling techniques.
    """
    run_stochastic_stride()
    run_probabilistic_dread()
    run_agentic_attack_trees()


if __name__ == "__main__":
    main()
