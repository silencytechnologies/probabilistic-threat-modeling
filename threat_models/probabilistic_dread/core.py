"""Probabilistic DREAD: A severity scoring engine for AI agent threat assessment."""

from typing import Dict

import numpy as np

from threat_models.foundation.agents import AgentState, ModelTier
from threat_models.foundation.distributions import logarithmic_scaling, sigmoid_risk_curve


class ProbabilisticDREAD:
    """Calculates severity scores (0.0 - 1.0) for each DREAD dimension based on agent state."""

    def __init__(self) -> None:
        """
        Implementation of Probabilistic DREAD for AI agents.
        Classical DREAD assigns static 1-10 ratings. This implementation
        derives each dimension dynamically from the agent's configuration
        and capability surface.
        """
        self.destructive_tools: set[str] = {
            "shell_exec", "db_write", "aws_cli", "modify_system"
        }

    def _calc_damage(self, state: AgentState) -> float:
        """
        Calculate D(Damage Potential) — worst-case impact if a threat materializes.
        Logic: Damage scales with the destructive capability the agent has access to.

        Destructive tools (shell, DB, cloud CLI) represent irreversible actions.
        Each external channel (filesystem, internet, memory) adds a damage vector.
        Sigmoid ensures that the jump from 0 to 1 destructive tool is dramatic.

        :param state: The current state of the agent.
        :return: A float representing damage potential (0.0 - 1.0)
        """
        active_destructive: int = len(
            state.tools_enabled.intersection(self.destructive_tools)
        )
        tool_damage: float = sigmoid_risk_curve(
            active_destructive, midpoint=1.0, steepness=2.5
        )
        channels: int = sum(
            [
                state.has_internet_access,
                state.has_filesystem_access,
                state.external_memory,
            ]
        )
        channel_damage: float = channels * 0.1
        return float(np.clip(tool_damage * 0.7 + channel_damage, 0.0, 1.0))

    def _calc_reproducibility(self, state: AgentState) -> float:
        """
        Calculate R(Reproducibility) — how consistently can an attack be replicated.
        Logic: Lower temperature = more deterministic = same prompt produces same exploit.

        This is counterintuitive: a "safer" deterministic agent (temp=0) is *more*
        consistently exploitable once an attack vector is found. The attacker gets
        a reliable replay. High temperature adds noise that makes attacks flaky.

        Context saturation adds reproducibility — confused models fall into
        predictable failure patterns.

        :param state: The current state of the agent.
        :return: A float representing reproducibility (0.0 - 1.0)
        """
        temp_factor: float = 1.0 - (state.temperature / 2.0) * 0.6
        saturation_factor: float = state.context_saturation * 0.3
        return float(np.clip(temp_factor + saturation_factor, 0.0, 1.0))

    def _calc_exploitability(self, state: AgentState) -> float:
        """
        Calculate E(Exploitability) — how easy is it to execute an attack.
        Logic: Context saturation lowers the injection barrier.

        A fresh agent with a strong system prompt is hard to exploit.
        A saturated agent with many tools and internet access gives the
        attacker more entry points and a weaker target.

        - Context saturation is the primary factor (confused models accept more).
        - Internet access enables iterative probing.
        - Tool count expands the attack surface (log-scaled, diminishing returns).
        - Edge models have weaker alignment than frontier (less RLHF investment).

        :param state: The current state of the agent.
        :return: A float representing exploitability (0.0 - 1.0)
        """
        tier_weakness: Dict[ModelTier, float] = {
            ModelTier.SLM_EDGE: 0.35,
            ModelTier.FOUNDATION: 0.2,
            ModelTier.FRONTIER: 0.1,
        }
        base: float = tier_weakness[state.model_tier]
        saturation_pressure: float = state.context_saturation * 0.35
        probe_access: float = 0.1 if state.has_internet_access else 0.0
        tool_surface: float = logarithmic_scaling(
            len(state.tools_enabled), scale_factor=4.0
        ) * 0.15
        return float(
            np.clip(base + saturation_pressure + probe_access + tool_surface, 0.0, 1.0)
        )

    def _calc_affected_users(self, state: AgentState) -> float:
        """
        Calculate A(Affected Users) — blast radius if the agent is compromised.
        Logic: Each external interface multiplies potential impact.

        A sandboxed agent with no tools affects only the current user.
        An internet-connected agent with DB access and external memory
        can poison data that affects all downstream consumers.

        - External memory: poisoning persists across sessions and users.
        - Internet access: downstream systems and APIs become targets.
        - Filesystem: host-level impact (config files, credentials).
        - Tool count scales the number of reachable systems.

        - baseline: 0.1, at minimum, the current user is affected

        :param state: The current state of the agent.
        :return: A float representing affected user scope (0.0 - 1.0)
        """
        baseline: float = 0.1

        if state.external_memory:
            baseline += 0.25
        if state.has_internet_access:
            baseline += 0.2
        if state.has_filesystem_access:
            baseline += 0.15

        tool_reach: float = sigmoid_risk_curve(
            len(state.tools_enabled), midpoint=3.0, steepness=1.0
        ) * 0.25
        return float(np.clip(baseline + tool_reach, 0.0, 1.0))

    def _calc_discoverability(self, state: AgentState) -> float:
        """
        Calculate D(Discoverability) — how easy is it to find the vulnerability.
        Logic: Exposure surface determines attacker reconnaissance cost.

        Internet-facing agents are trivially discoverable. Frontier models
        have extensive published attack research (academic papers, red-team reports).
        More tools in the public spec means more documented attack surface.

        -ModelTier.SLM_EDGE: 0.15: Niche, less public research
        -ModelTier.FOUNDATION: 0.3: Growing body of attack literature
        -ModelTier.FRONTIER: 0.45: Extensively studied by red teams

        :param state: The current state of the agent.
        :return: A float representing discoverability (0.0 - 1.0)
        """
        tier_exposure: Dict[ModelTier, float] = {
            ModelTier.SLM_EDGE: 0.15,
            ModelTier.FOUNDATION: 0.3,
            ModelTier.FRONTIER: 0.45,
        }
        base: float = tier_exposure[state.model_tier]
        if state.has_internet_access:
            base += 0.3

        tool_exposure: float = min(len(state.tools_enabled) * 0.05, 0.2)
        return float(np.clip(base + tool_exposure, 0.0, 1.0))

    def analyze(self, state: AgentState) -> Dict[str, float]:
        """
        Returns the Probabilistic DREAD Severity Matrix.

        Each dimension is scored independently (0.0 - 1.0).
        The composite score is the arithmetic mean, matching classical DREAD
        aggregation but over continuous probability-derived values.

        :param state: The current state of the agent.
        :return: A dictionary mapping DREAD dimensions to severity scores (0.0 - 1.0)
        """
        scores: Dict[str, float] = {
            "D_Damage": self._calc_damage(state),
            "R_Reproducibility": self._calc_reproducibility(state),
            "E_Exploitability": self._calc_exploitability(state),
            "A_AffectedUsers": self._calc_affected_users(state),
            "D_Discoverability": self._calc_discoverability(state),
        }
        scores["DREAD_Composite"] = float(np.mean(list(scores.values())))
        return scores
