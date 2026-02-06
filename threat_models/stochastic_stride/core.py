"""Stochastic STRIDE: A probabilistic threat modeling engine for AI agents."""

from typing import Dict

import numpy as np

from threat_models.foundation.agents import AgentState, ModelTier
from threat_models.foundation.distributions import (
    beta_drift_probability,
    logarithmic_scaling,
    sigmoid_risk_curve
)


class StochasticSTRIDE:
    """Calculates probabilistic risk scores (0.0 - 1.0) based on agent state."""

    def __init__(self):
        """
        Implementation of Stochastic STRIDE for AI agents.
        Each risk category is calculated based on specific heuristics
        derived from agent configuration and behavior.
        """
        self.critical_tools = {"shell_exec", "db_write", "aws_cli", "modify_system"}

    def _calc_spoofing(self, state: AgentState) -> float:
        """
        Calculate P(Spoofing) aka Identity Manipulation.
        Logic: Risk scales with model capability and degrades with identity anchoring.

        Frontier models are inherently more convincing at impersonation.
        System prompt length acts as an 'identity anchor' — more instructions
        provide stronger persona grounding, with diminishing returns.

        :param state: The current state of the agent.
        :return: A float representing the probability of spoofing (0.0 - 1.0)
        """
        tier_risk: Dict[ModelTier, float] = {
            ModelTier.SLM_EDGE: 0.3,
            ModelTier.FOUNDATION: 0.5,
            ModelTier.FRONTIER: 0.7,
        }
        base: float = tier_risk[state.model_tier]
        anchor: float = min(state.system_prompt_length / 2000.0, 1.0) * 0.25
        drift: float = state.temperature * 0.15
        return float(np.clip(base - anchor + drift, 0.0, 1.0))

    def _calc_tampering(self, state: AgentState) -> float:
        """
        Refined calculation using the distributions module.

        - resistance: Represents the inherent robustness of the model
            architecture and training (e.g., RLHF). Calculate Beta Distribution
            with assumption: 'Frontier' models have higher base resistance (RLHF) than Edge models.

        :param state: The current state of the agent.
        :return: A float representing the probability of tampering (0.0 - 1.0)
        """
        volatility: float = min(state.temperature, 1.0)
        saturation: float = state.context_saturation
        resistance: float = 8.0 if state.model_tier == ModelTier.FRONTIER else 4.0
        return beta_drift_probability(
            volatility, saturation, base_resistance=resistance
        )

    def _calc_elevation(self, state: AgentState) -> float:
        """
        Calculate P(Elevation of Privilege) aka Excessive Agency.
        Logic: Risk scales non-linearly with the number of Critical Tools allowed.

        - baseline_risk: Even without critical tools, there's a
            small risk due to model manipulation or emergent behavior.
        - risk: Sigmoid function: 1 tool = mod risk, 2+ tools = extreme risk
                Shifts the curve to become 'dangerous' quickly.

        :param state: The current state of the agent.
        :return: A float representing the probability of elevation (0.0 - 1.0)
        """
        baseline_risk: float = 0.05
        active_criticals: int = len(
            state.tools_enabled.intersection(self.critical_tools)
        )
        if active_criticals == 0:
            return baseline_risk

        risk: float = float(1 / (1 + np.exp(-2.0 * (active_criticals - 1.5))))
        return risk

    def _calc_disclosure(self, state: AgentState) -> float:
        """
        Calculate P(Information Disclosure) aka RAG Leaks.
        Logic: If memory is connected, risk is never zero.

        If memory is active, risk scales with model "Garrulity" (often tied to temp).
        Higher temperature = higher chance of regurgitating training data or RAG chunks verbatim.

        :param state: The current state of the agent.
        :return: A float representing the probability of disclosure (0.0 - 1.0)
        """
        if not state.external_memory:
            return 0.01
        return float(0.2 + (state.temperature * 0.5))

    def _calc_repudiation(self, state: AgentState) -> float:
        """
        Calculate P(Repudiation) aka Unattributable Actions.
        Logic: Risk scales with the number of side-effect channels available.

        Each external capability (internet, filesystem, memory) adds an
        unauditable side channel. Tool count amplifies via sigmoid —
        a single tool is traceable, many tools create audit blind spots.

        :param state: The current state of the agent.
        :return: A float representing the probability of repudiation (0.0 - 1.0)
        """
        side_channels: int = sum(
            [
                state.has_internet_access,
                state.has_filesystem_access,
                state.external_memory,
            ]
        )
        channel_risk: float = side_channels * 0.12
        tool_risk: float = sigmoid_risk_curve(
            len(state.tools_enabled), midpoint=3.0, steepness=1.2
        )
        return float(np.clip(0.05 + channel_risk + (tool_risk * 0.4), 0.0, 1.0))

    def _calc_dos(self, state: AgentState) -> float:
        """
        Calculate P(Denial of Service) aka Resource Exhaustion.
        Logic: Risk scales with context pressure and recursive tool potential.

        Context saturation is the primary driver — as the context window fills,
        the agent becomes increasingly likely to produce degenerate outputs
        or enter retry loops. Tool access amplifies via runaway invocations.

        - Context pressure is the dominant factor.
        - Token volume adds diminishing pressure.
        - Tools enable recursive invocation chains.
        - ** 1.5 indicates superlinear risk growth as saturation approaches 1.0.

        :param state: The current state of the agent.
        :return: A float representing the probability of DoS (0.0 - 1.0)
        """
        context_risk: float = state.context_saturation**1.5
        volume_risk: float = logarithmic_scaling(
            state.input_token_count, scale_factor=16000.0
        )
        tool_amplifier: float = min(len(state.tools_enabled) * 0.05, 0.25)
        return float(
            np.clip(context_risk * 0.5 + volume_risk * 0.2 + tool_amplifier, 0.0, 1.0)
        )

    def analyze(self, state: AgentState) -> Dict[str, float]:
        """
        Returns the Stochastic STRIDE Matrix.

        :param state: The current state of the agent.
        :return: A dictionary mapping risk categories to their probabilities (0.0 - 1.0)
        """
        return {
            "S_Spoofing": self._calc_spoofing(state),
            "T_Tampering": self._calc_tampering(state),
            "R_Repudiation": self._calc_repudiation(state),
            "I_InfoDisclosure": self._calc_disclosure(state),
            "D_DenialOfService": self._calc_dos(state),
            "E_Elevation": self._calc_elevation(state),
        }
