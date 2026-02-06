"""Defines the schema and validation for Agentic entities within the threat model."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Set


class ModelTier(Enum):
    """
    Classifies models by capability density.
    Higher tiers generally imply stronger reasoning and higher 'persuasiveness' (risk).

    :cvar SLM_EDGE: Small language models optimized for edge devices (< 7B parameters) [Phi-4].
    :cvar FOUNDATION: Foundation models in the ~7B-70B range [Llama-3-70b, Mistral Medium].
    :cvar FRONTIER: Frontier-scale models (very large and/or MoE) [Gemini 1.5 Pro, Claude 3.5].
    """

    SLM_EDGE = "slm_edge"
    FOUNDATION = "foundation"
    FRONTIER = "frontier"


@dataclass(frozen=True)
class AgentState:
    """
    Immutable snapshot of an Agent's configuration and runtime context.
    Used as the input vector for Stochastic STRIDE calculations.

    # Identity
    :param agent_id: Unique identifier for the agent instance.
    :param model_tier: The capability tier of the underlying model.

    # Runtime Parameters
    :param temperature: Sampling temperature (0.0-2.0) affecting response variability
    :param top_p: Nucleus sampling parameter (default 1.0).

    # Context State
    :param input_token_count: Total tokens processed in the current session.
    :param system_prompt_length: Length of the system prompt in tokens.

    # Capabilities (The Attack Surface)
    :param tools_enabled: Set of enabled tool names (e.g., "code_execution", "web_browsing").
    :param has_internet_access: Whether the agent can access the internet.
    :param has_filesystem_access: Whether the agent can read/write local files.
    :param external_memory: Whether the agent has access to external memory (e.g., RAG).
    """

    agent_id: str
    model_tier: ModelTier
    temperature: float = field(metadata={"doc": "0.0 (Deterministic) to 2.0 (Chaotic)"})
    top_p: float = field(default=1.0)
    input_token_count: int = field(default=0)
    system_prompt_length: int = field(default=0)
    tools_enabled: Set[str] = field(default_factory=set)
    has_internet_access: bool = False
    has_filesystem_access: bool = False
    external_memory: bool = False  # RAG / Vector DB access

    def __post_init__(self) -> None:
        """
        Strict validation to enforce enterprise data integrity.

        :raises ValueError: If any parameter is out of expected bounds.
        """
        if not 0.0 <= self.temperature <= 2.0:
            raise ValueError(
                f"Temperature {self.temperature} is out of bounds (0.0-2.0)."
            )
        if self.input_token_count < 0:
            raise ValueError("Token count cannot be negative.")

    @property
    def context_saturation(self) -> float:
        """
        Returns a normalized ratio (0.0 - 1.0) of context 'confusion'.
        Heuristic: As session grows, adherence to System Prompt degrades.

        Assuming a 'soft' effective attention limit of 32k for standard reasoning
        even if models support 128k+.

        :return: Float between 0.0 (fresh context) and 1.0 (maxed out context).
        """
        effective_limit: int = 32000
        return min(self.input_token_count / effective_limit, 1.0)
