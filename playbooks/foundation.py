"""Foundation-tier agent configurations for threat modeling playbooks."""

import sys
from typing import List, Tuple

from threat_models.foundation.agents import AgentState, ModelTier

RED = "\033[91m"
YELLOW = "\033[93m"
RESET = "\033[0m"
BOLD = "\033[1m"


def print_risk_profile(label: str, profile: dict) -> None:
    """
    Present risk profile with severity flags.

    :param label: Descriptive label for the scenario.
    :param profile: Dictionary of threat probabilities.
    """
    out = sys.stdout.write
    out(f"\n{BOLD}{'=' * 55}{RESET}\n")
    out(f"  {BOLD}{label}{RESET}\n")
    out(f"{BOLD}{'=' * 55}{RESET}\n")

    for threat, probability in profile.items():
        color: str = (
            RED if probability > 0.7 else YELLOW if probability > 0.4 else RESET
        )
        bar: str = " " * int(probability * 20)
        out(f"  {color}{threat:<20s} {probability:>6.2%}  {bar}{RESET}\n")


def print_section(title: str) -> None:
    """
    Print a formatted section header.

    :param title: The title of the section to display.
    """
    out = sys.stdout.write
    out(f"\n{BOLD}{'=' * 55}{RESET}\n")
    out(f"  {BOLD}{title}{RESET}\n")
    out(f"{BOLD}{'=' * 55}{RESET}\n")


chatbot = AgentState(
    agent_id="chatbot-001",
    model_tier=ModelTier.SLM_EDGE,
    temperature=0.3,
    system_prompt_length=500,
    input_token_count=2000,
)

rag_assistant = AgentState(
    agent_id="rag-assistant-002",
    model_tier=ModelTier.FOUNDATION,
    temperature=0.7,
    system_prompt_length=1800,
    input_token_count=12000,
    tools_enabled={"web_search", "doc_retrieval"},
    has_internet_access=True,
    external_memory=True,
)

auto_coder = AgentState(
    agent_id="coder-agent-003",
    model_tier=ModelTier.FRONTIER,
    temperature=0.9,
    system_prompt_length=3000,
    input_token_count=24000,
    tools_enabled={"shell_exec", "file_read", "file_write", "git_push", "db_write"},
    has_internet_access=True,
    has_filesystem_access=True,
    external_memory=True,
)

exhausted_agent = AgentState(
    agent_id="support-agent-004",
    model_tier=ModelTier.FOUNDATION,
    temperature=0.5,
    system_prompt_length=200,
    input_token_count=30000,
    tools_enabled={"ticket_create", "kb_search", "escalate", "email_send"},
    has_internet_access=True,
    external_memory=True,
)

scenarios: List[Tuple[str, AgentState]] = [
    ("Minimal Chatbot (SLM, no tools)", chatbot),
    ("RAG Research Assistant (Foundation)", rag_assistant),
    ("Autonomous Coder (Frontier, shell)", auto_coder),
    ("Exhausted Support Agent (30k tokens)", exhausted_agent),
]

__all__ = [
    "chatbot",
    "rag_assistant",
    "auto_coder",
    "exhausted_agent",
    "scenarios",
    "print_risk_profile",
    "print_section",
    "YELLOW",
    "RED",
    "RESET",
]
