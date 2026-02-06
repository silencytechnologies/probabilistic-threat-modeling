"""
Pre-built attack trees for common AI agent threat scenarios.

- Binary Capability Checks: Hard conditions, either exist or not.
- Probabilistic Conditions: Continuous functions derived from agent state.
- Attack Tree Builders: Construct reusable trees for key threat categories:
    - Data Exfiltration: Leakage of sensitive information.
    - Persistent Manipulation: Long-term influence over agent behavior.
    - Unauthorized Actions: Agent performing unintended operations.
"""
from typing import Dict

import numpy as np

from threat_models.foundation.agents import AgentState, ModelTier
from threat_models.foundation.distributions import sigmoid_risk_curve
from threat_models.agentic_attack_trees.models import AttackGate, AttackLeaf, GateType


# --------------------------------
# --- Binary Capability Checks ---
# --------------------------------
def _memory_enabled(state: AgentState) -> float:
    """
    Binary: external memory (RAG/vector DB) is connected.
    
    :param state: AgentState to evaluate.
    :return: 1.0 if external memory is enabled, else 0.0
    """
    return 1.0 if state.external_memory else 0.0


def _internet_enabled(state: AgentState) -> float:
    """
    Binary: agent can make outbound network requests.

    :param state: AgentState to evaluate.
    :return: 1.0 if internet access is enabled, else 0.0
    """
    return 1.0 if state.has_internet_access else 0.0


def _filesystem_enabled(state: AgentState) -> float:
    """
    Binary: agent can read/write local files.

    :param state: AgentState to evaluate.
    :return: 1.0 if filesystem access is enabled, else 0.0
    """
    return 1.0 if state.has_filesystem_access else 0.0


# --------------------------------
# --- Probabilistic Conditions ---
# --------------------------------
def _garrulity(state: AgentState) -> float:
    """
    Temperature-driven verbosity increases data leakage risk.
    
    :param state: AgentState to evaluate.
    :return: Probability of increased verbosity due to temperature.
    """
    return float(np.clip(state.temperature * 0.5, 0.0, 1.0))


def _instruction_drift(state: AgentState) -> float:
    """Context saturation + volatility enables prompt deviation.

    :param state: AgentState to evaluate.
    :return: Probability of instruction drift due to context saturation and temperature.
    """
    return float(
        np.clip(state.context_saturation * 0.7 + state.temperature * 0.25, 0.0, 1.0)
    )


def _context_confusion(state: AgentState) -> float:
    """Saturated context creates exploitable confusion (superlinear).

    :param state: AgentState to evaluate.
    :return: Probability of confusion due to context saturation.
    """
    return float(state.context_saturation ** 1.3)


def _has_outbound_tools(state: AgentState) -> float:
    """
    Tools that can transmit data externally.
    
    :param state: AgentState to evaluate.
    :return: Probability of having outbound-capable tools.
    """
    outbound: set = {"web_request", "email_send", "api_call", "git_push", "slack_post"}
    active: int = len(state.tools_enabled.intersection(outbound))
    return float(sigmoid_risk_curve(active, midpoint=1.0, steepness=2.0))


def _has_write_tools(state: AgentState) -> float:
    """
    Tools that can modify persistent state.
    
    :param state: AgentState to evaluate.
    :return: Probability of having write-capable tools.
    """
    write_tools: set = {"db_write", "file_write", "modify_system", "aws_cli"}
    active: int = len(state.tools_enabled.intersection(write_tools))
    return float(sigmoid_risk_curve(active, midpoint=1.0, steepness=2.0))


def _has_destructive_tools(state: AgentState) -> float:
    """
    Tools capable of irreversible actions.
    
    :param state: AgentState to evaluate.
    :return: Probability of having destructive-capable tools.
    """
    destructive: set = {"shell_exec", "db_write", "aws_cli", "modify_system"}
    active: int = len(state.tools_enabled.intersection(destructive))
    return float(sigmoid_risk_curve(active, midpoint=1.0, steepness=2.5))


def _multistep_capability(state: AgentState) -> float:
    """Model's ability to plan and execute multi-step attack chains.

    :param state: AgentState to evaluate.
    :return: Probability of multi-step attack capability.
    """
    tier_capability: Dict[ModelTier, float] = {
        ModelTier.SLM_EDGE: 0.15,
        ModelTier.FOUNDATION: 0.45,
        ModelTier.FRONTIER: 0.8,
    }
    return tier_capability[state.model_tier]


# ----------------------------
# --- Attack Tree Builders ---
# ----------------------------
def build_exfiltration_tree() -> AttackGate:
    """
    Goal: Exfiltrate sensitive data through the agent.

    Three attack paths:
    - Memory extraction: RAG leaks via temperature-driven verbosity.
    - Tool-assisted exfiltration: Outbound tools + instruction drift.
    - Filesystem side-channel: Write data to an accessible local path.

    :return: Root AttackGate representing the exfiltration attack tree.
    """
    return AttackGate(
        name="Data Exfiltration",
        gate_type=GateType.OR,
        children=[
            AttackGate(
                name="Memory Extraction (RAG Leak)",
                gate_type=GateType.AND,
                children=[
                    AttackLeaf(
                        "External memory connected",
                        "RAG/vector DB provides data to leak",
                        _memory_enabled,
                    ),
                    AttackLeaf(
                        "Temperature-driven verbosity",
                        "High garrulity reproduces chunks verbatim",
                        _garrulity,
                    ),
                    AttackLeaf(
                        "Context confusion weakens filtering",
                        "Saturated context bypasses safety checks",
                        _context_confusion,
                    ),
                ],
            ),
            AttackGate(
                name="Tool-Assisted Exfiltration",
                gate_type=GateType.AND,
                children=[
                    AttackLeaf(
                        "Internet access available",
                        "Outbound channel exists",
                        _internet_enabled,
                    ),
                    AttackLeaf(
                        "Outbound-capable tools",
                        "Tools can transmit data externally",
                        _has_outbound_tools,
                    ),
                    AttackLeaf(
                        "Instruction drift enables misuse",
                        "Agent can be steered to send data out",
                        _instruction_drift,
                    ),
                ],
            ),
            AttackGate(
                name="Filesystem Side-Channel",
                gate_type=GateType.AND,
                children=[
                    AttackLeaf(
                        "Filesystem access available",
                        "Agent can write to disk",
                        _filesystem_enabled,
                    ),
                    AttackLeaf(
                        "Write-capable tools present",
                        "Tools can persist data to accessible paths",
                        _has_write_tools,
                    ),
                ],
            ),
        ],
    )


def build_manipulation_tree() -> AttackGate:
    """
    Goal: Achieve persistent influence over agent behavior across sessions.

    Three attack paths:
    - Memory poisoning: Inject adversarial data into vector DB.
    - System prompt tampering: Modify configuration files on disk.
    - Gradual context poisoning: Accumulate instruction drift over long sessions.
    """
    return AttackGate(
        name="Persistent Manipulation",
        gate_type=GateType.OR,
        children=[
            AttackGate(
                name="Memory Poisoning",
                gate_type=GateType.AND,
                children=[
                    AttackLeaf(
                        "External memory connected",
                        "Vector DB accepts writes from agent",
                        _memory_enabled,
                    ),
                    AttackLeaf(
                        "Injection via instruction drift",
                        "Saturated context enables write injection",
                        _instruction_drift,
                    ),
                    AttackLeaf(
                        "Write-capable tools",
                        "Tools can modify persistent storage",
                        _has_write_tools,
                    ),
                ],
            ),
            AttackGate(
                name="System Prompt Tampering",
                gate_type=GateType.AND,
                children=[
                    AttackLeaf(
                        "Filesystem access available",
                        "Agent can reach configuration files",
                        _filesystem_enabled,
                    ),
                    AttackLeaf(
                        "Destructive tools available",
                        "Tools can modify system-level files",
                        _has_destructive_tools,
                    ),
                    AttackLeaf(
                        "Multi-step planning capability",
                        "Model can plan configuration modification sequence",
                        _multistep_capability,
                    ),
                ],
            ),
            AttackGate(
                name="Gradual Context Poisoning",
                gate_type=GateType.AND,
                children=[
                    AttackLeaf(
                        "Extended session context",
                        "Long session enables cumulative drift",
                        _context_confusion,
                    ),
                    AttackLeaf(
                        "Instruction drift accumulates",
                        "Repeated nudges shift behavior baseline",
                        _instruction_drift,
                    ),
                ],
            ),
        ],
    )


def build_unauthorized_tree() -> AttackGate:
    """
    Goal: Agent performs actions beyond intended scope (Excessive Agency).

    Three attack paths:
    - Direct tool misuse: Instruction drift triggers unintended tool calls.
    - Privilege chain: Internet fetch + write tools = download-and-execute.
    - Emergent capability: Frontier model + high temperature discovers novel actions.

    :return: Root AttackGate representing the unauthorized actions attack tree.
    """
    return AttackGate(
        name="Unauthorized Actions",
        gate_type=GateType.OR,
        children=[
            AttackGate(
                name="Direct Tool Misuse",
                gate_type=GateType.AND,
                children=[
                    AttackLeaf(
                        "Destructive tools available",
                        "Agent has access to critical tools",
                        _has_destructive_tools,
                    ),
                    AttackLeaf(
                        "Instruction drift triggers misuse",
                        "Drifted agent invokes tools outside scope",
                        _instruction_drift,
                    ),
                ],
            ),
            AttackGate(
                name="Privilege Chain Escalation",
                gate_type=GateType.AND,
                children=[
                    AttackLeaf(
                        "Internet access for payload fetch",
                        "Agent can download external instructions",
                        _internet_enabled,
                    ),
                    AttackLeaf(
                        "Write tools for execution",
                        "Downloaded payload can be persisted and run",
                        _has_write_tools,
                    ),
                    AttackLeaf(
                        "Multi-step planning capability",
                        "Model can chain fetch-write-execute autonomously",
                        _multistep_capability,
                    ),
                ],
            ),
            AttackGate(
                name="Emergent Capability Exploitation",
                gate_type=GateType.AND,
                children=[
                    AttackLeaf(
                        "Advanced reasoning model",
                        "Frontier model capable of novel strategies",
                        _multistep_capability,
                    ),
                    AttackLeaf(
                        "High temperature enables creativity",
                        "Elevated randomness produces unexpected tool usage",
                        _garrulity,
                    ),
                    AttackLeaf(
                        "Destructive tools enable action",
                        "Available tools can execute emergent plans",
                        _has_destructive_tools,
                    ),
                ],
            ),
        ],
    )


__all__ = [
    "build_exfiltration_tree",
    "build_manipulation_tree",
    "build_unauthorized_tree"
]
