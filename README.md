<div align="center">

<br>

# Probabilistic Threat Modeling

<br>

Measure the risk before it acts — smart<br>boundaries for agentic systems.

<br>

<a href="#methodology"><img src="images/discover-button.svg" alt="Discover"></a>

<br>

<sup>threat modeling for autonomous ai agents</sup>


<a href="#methodology">Methodology</a>&nbsp;&nbsp;&nbsp;&bull;&nbsp;&nbsp;&nbsp;<a href="#stochastic-stride">STRIDE</a>&nbsp;&nbsp;&nbsp;&bull;&nbsp;&nbsp;&nbsp;<a href="#agentic-attack-trees">Attack Trees</a>&nbsp;&nbsp;&nbsp;&bull;&nbsp;&nbsp;&nbsp;<a href="#probabilistic-dread">DREAD</a>&nbsp;&nbsp;&nbsp;&bull;&nbsp;&nbsp;&nbsp;<a href="#implementation">Implementation</a>&nbsp;&nbsp;&nbsp;&bull;&nbsp;&nbsp;&nbsp;<a href="#connect">Connect</a>

<br>

![Python](https://img.shields.io/badge/Python_3.10+-1A191A?style=flat-square&logo=python&logoColor=EDE5DA)
![scipy](https://img.shields.io/badge/scipy-1A191A?style=flat-square&logo=scipy&logoColor=EDE5DA)
![Probabilistic](https://img.shields.io/badge/Probabilistic-1A191A?style=flat-square&logoColor=EDE5DA)
![STRIDE](https://img.shields.io/badge/STRIDE-1A191A?style=flat-square&logoColor=EDE5DA)
![DREAD](https://img.shields.io/badge/DREAD-1A191A?style=flat-square&logoColor=EDE5DA)
![Attack Trees](https://img.shields.io/badge/Attack_Trees-1A191A?style=flat-square&logoColor=EDE5DA)
![Pure Functions](https://img.shields.io/badge/Pure_Functions-1A191A?style=flat-square&logoColor=EDE5DA)

</div>

<br>

<br>

## About

Traditional threat modeling tells you what *might* go wrong. That approach breaks down when the system itself is probabilistic. Modern AI agents sample from distributions, operate under shifting context constraints, and invoke tools in ways that can't be fully mapped out ahead of time.

This repository treats threat modeling as a **quantitative practice**, not a checklist exercise.

Instead of enumerating hypothetical attacks from OWASP TOP 10 lists, it uses probability functions to score risk based on observable agent state. The intent is to give security teams and platform engineers a runtime signal they can threshold, alert on, and track over time — instead of exhaustively cataloging failure modes.

Each model in this repo adapts a classical threat framework for agentic AI systems. The underlying structure is preserved, but the assumptions are replaced with ones that actually hold for stochastic, autonomous behavior.

<br>

## Methodology

At its core, a threat model asks three questions:

<table>
<tr>
<td width="33%" valign="top">

### What can go wrong?

Identify failure modes specific to autonomous agents — persona drift, instruction injection, context exhaustion, excessive agency — rather than classical software vulnerabilities.

</td>
<td width="33%" valign="top">

### How likely is it?

Score each threat as a **probability over agent state**, using distributions that match observed risk dynamics: beta, sigmoid, logarithmic, and linear composition.

</td>
<td width="33%" valign="top">

### What should we do?

Turn continuous risk scores into operational signals — thresholds, alerts, and trends — that SOC teams and platform engineers can act on in production.

</td>
</tr>
</table>

<br>

The models here apply that discipline to a class of systems where it's largely missing: autonomous AI agents. Each adaptation keeps the analytical spine of the original framework, while dropping the assumption that the system behaves deterministically or follows a fixed control path.

<br>

<div align="center">

<img src="images/Threat-Modeling-Silency-Technologies.png" alt="Threat Modeling Pipeline" width="900">


<sub>Classification &rarr; Scoring &rarr; Attack Modeling pipeline</sub>

</div>

<br>

<br>

## Stochastic STRIDE

STRIDE was designed for software where you can enumerate entry points, trace data flows, and draw trust boundaries with a marker. That mental model doesn't survive contact with AI agents.

An agent's risk profile isn't just a function of its architecture. The same agent that behaves safely at temperature `0.2` with a short context can become dangerous at temperature `0.9`, with a long context window and access to a shell.

Stochastic STRIDE treats each threat category as a **probability over agent state**, rather than a yes/no classification.

<br>

### Why Probabilistic

The relevant question is no longer *"can this agent be jailbroken?"* but *"what is the probability of instruction drift given this configuration?"*

That distinction matters operationally. A SOC team doesn't need to be reminded that prompt injection is possible in theory. They need to know that *this deployment* just crossed a risk threshold because its context window is nearly saturated and it has write access to multiple critical systems.

<br>

### STRIDE Reinterpretation for Agents

Each classical STRIDE category maps to an AI-specific failure mode:

<br>

| STRIDE Category | Classical Meaning | Agent Reinterpretation | Primary Risk Drivers |
|:---|:---|:---|:---|
| **Spoofing** | Identity forgery | Persona drift or identity manipulation | Model capability tier, system prompt anchoring, temperature |
| **Tampering** | Data modification | Instruction drift (prompt injection, jailbreaks) | Context saturation, temperature volatility, RLHF resistance |
| **Repudiation** | Deniable actions | Unattributable side effects across channels | Side-channel count (network, filesystem, memory), tool surface area |
| **Information Disclosure** | Data leaks | RAG regurgitation, training data extraction | External memory, model verbosity (temperature) |
| **Denial of Service** | Availability loss | Context exhaustion, degenerate loops | Context saturation (superlinear), token volume, recursive tool access |
| **Elevation of Privilege** | Unauthorized access | Excessive agency (OWASP LLM #08) | Critical tool count (sigmoid: 1 tool = moderate, 2+ = extreme) |

<br>

These risks are not independent. A saturated context window increases DoS risk, but it also makes instruction drift more likely. Adding tools raises elevation-of-privilege risk and simultaneously increases repudiation risk, because the audit surface grows combinatorially.

<br>

<div align="center">

<img src="images/Threat-Modeling-STRIDE-Silency-Technologies.png" alt="Stochastic STRIDE Architecture" width="560">

<sub>Agent state parameters flow through transfer functions to produce the STRIDE risk matrix</sub>

</div>

<br>

### Distribution Selection

Different failure modes exhibit different risk shapes. The math intentionally reflects that:

- **Beta distributions** for Tampering — models the tension between adversarial pressure and RLHF resistance. Small configuration changes can abruptly push an agent from safe to compromised.
- **Sigmoid curves** for Elevation & Repudiation — captures threshold effects. One critical tool is manageable; the jump from two to three is where risk accelerates.
- **Logarithmic scaling** for context volume — diminishing returns. Moving from 1k to 10k tokens is significant; moving from 100k to 110k is not.
- **Linear composition** for Spoofing — additive interactions: capability sets the baseline, anchoring reduces it, temperature erodes it.

<br>

### Architecture Decision: State as Input

The agent is modeled as an **immutable snapshot** (`AgentState`), not a live system:

1. Risk scoring becomes a **pure function** — deterministic, testable, side-effect free.
2. The same engine can score a running deployment, a proposed configuration, or a hypothetical scenario.
3. State snapshots can be stored, diffed, and analyzed over time, enabling risk trending across a session.

<br>


<br>

## Agentic Attack Trees

Classical attack trees decompose a security goal into subgoals connected by AND/OR gates. That works when you can enumerate the steps an attacker must take. With autonomous agents, the attacker's path is no longer fixed — agents choose tools, sequence actions, and adapt based on context, making the tree itself probabilistic.

Agentic Attack Trees extend the classical model by assigning **probability distributions to each node** based on agent state. Instead of static boolean gates, each branch carries a likelihood that shifts with the agent's configuration, tool access, and runtime context.

Three pre-built trees cover the most common attacker objectives:

- **Data Exfiltration** — memory extraction (RAG leak), tool-assisted exfiltration, filesystem side-channel
- **Persistent Manipulation** — memory poisoning, system prompt tampering, gradual context poisoning
- **Unauthorized Actions** — direct tool misuse, privilege chain escalation, emergent capability exploitation

See [`threat_models/agentic_attack_trees/`](threat_models/agentic_attack_trees/) for the implementation.

<br>


<br>

## Probabilistic DREAD

DREAD scores risk across five dimensions: Damage, Reproducibility, Exploitability, Affected Users, and Discoverability. The classical version uses fixed integer ratings (typically 1–10), which collapse continuous risk into coarse buckets and lose the sensitivity needed for agentic systems.

Probabilistic DREAD replaces those fixed ratings with **continuous scoring functions** driven by agent state. Each DREAD dimension becomes a probability or severity curve that responds to configuration changes — tool grants, context growth, temperature shifts — rather than relying on subjective human estimates.

Key insight: **lower temperature increases severity**. A deterministic agent (temp=0) that's vulnerable to a specific prompt will be vulnerable to that exact same prompt every time — the attacker gets a reliable replay. High temperature adds noise that makes attacks flaky, even as it creates other risks (captured by STRIDE's Tampering score).

See [`threat_models/probabilistic_dread/`](threat_models/probabilistic_dread/) for the implementation.

<br>


<br>

## Implementation

The reference implementation provides a working Stochastic STRIDE engine in Python.

<br>
### Quick Start

```bash
pip install scipy
```

```python
from threat_models.stochastic_stride import (
  AgentState,
  ModelTier,
  StochasticSTRIDE
)

agent = AgentState(
    agent_id="coder-agent-003",
    model_tier=ModelTier.FRONTIER,
    temperature=0.9,
    input_token_count=24_000,
    tools_enabled={"shell_exec", "file_read", "file_write", "git_push", "db_write"},
    has_internet_access=True,
    has_filesystem_access=True,
    external_memory=True,
)

engine = StochasticSTRIDE()
results = engine.analyze(agent)

for category, probability in results.items():
    print(f"  {category}: {probability:.3f}")
```

<br>

### Model Tiers

| Tier | Scale | Examples | Base Risk |
|:---|:---|:---|:---|
| `SLM_EDGE` | < 7B params | Phi-4, Gemma 2B | Lower capability, lower base risk |
| `FOUNDATION` | 7B – 70B | Llama-3-70B, Mistral Medium | Moderate capability and risk |
| `FRONTIER` | Very large / MoE | Claude 3.5, Gemini 1.5 Pro | Highest capability, highest base risk |

<br>

<details>
<summary><strong>Example — Four Agent Profiles</strong></summary>

<br>

The included [playbook](playbooks/playbook_stochastic_stride.py) scores risk across four representative agent configurations:

| Agent | Profile | Highest Risk | Score |
|:---|:---|:---|---:|
| `chatbot-001` | Minimal SLM, no tools | Spoofing | ~0.30 |
| `rag-assistant-002` | Foundation + RAG, web search | Info Disclosure | ~0.55 |
| `coder-agent-003` | Frontier, shell + filesystem | Elevation | ~0.88 |
| `support-agent-004` | Foundation, 30k context | Denial of Service | ~0.65 |

```bash
python run_threat_models_examples.py
```

</details>

<br>

### Project Structure

```
probabilistic-threat-modeling/
│
├── pyproject.toml                      # project metadata + dependencies (no requirements.txt)
├── README.md
├── run_threat_models_examples.py       # runs all playbook examples sequentially
│
├── playbooks/                          # user-facing example runners (pretty CLI output)
│   ├── foundation.py                   # shared scenarios + output helpers
│   ├── playbook_stochastic_stride.py
│   ├── playbook_agentic_attack_trees.py
│   └── playbook_probabilistic_dread.py
│
├── threat_models/                      # threat model implementations (pure scoring engines)
│   ├── foundation/
│   │   ├── agents.py                   # AgentState + ModelTier
│   │   └── distributions.py            # sigmoid/log/beta helpers
│   ├── stochastic_stride/
│   │   ├── __init__.py
│   │   └── core.py
│   ├── agentic_attack_trees/
│   │   ├── __init__.py
│   │   ├── core.py
│   │   ├── models.py
│   │   └── trees.py
│   └── probabilistic_dread/
│       ├── __init__.py
│       └── core.py
│
└── images/                             # architecture and flow diagrams
```


<br>

## Scope & Limitations

This is a point-in-time, configuration-based risk framework. It intentionally does not cover:

- **Multi-agent coordination** — risk emerging from interactions across agent meshes
- **Prompt content analysis** — scoring is based on configuration and state, not the prompt itself
- **Temporal dynamics** — risk is evaluated at a point in time, not as a trajectory

A session-level model that captures how quickly saturation is increasing, or how tool usage patterns shift over time, would add predictive power. That remains future work.


<br>

## Connect

<div align="center">

<a href="https://silency.io?utm_source=github&utm_medium=readme&utm_campaign=probabilistic-threat-modeling">
  <img src="https://img.shields.io/badge/Website-1A191A?style=flat-square&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIyNCIgaGVpZ2h0PSIyNCIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9IiNhNjliOGUiIHN0cm9rZS13aWR0aD0iMiIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIiBzdHJva2UtbGluZWpvaW49InJvdW5kIj48Y2lyY2xlIGN4PSIxMiIgY3k9IjEyIiByPSIxMCIvPjxwYXRoIGQ9Ik0yIDEyaDIwIi8+PHBhdGggZD0iTTEyIDJhMTUuMyAxNS4zIDAgMCAxIDQgMTAgMTUuMyAxNS4zIDAgMCAxLTQgMTAgMTUuMyAxNS4zIDAgMCAxLTQtMTAgMTUuMyAxNS4zIDAgMCAxIDQtMTAiLz48L3N2Zz4=&logoColor=a69b8e" alt="Website">
</a>&nbsp;
<a href="https://www.linkedin.com/in/silency-technologies-a2378239a/">
  <img src="https://img.shields.io/badge/LinkedIn-1A191A?style=flat-square&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0iI2E2OWI4ZSI+PHBhdGggZD0iTTIwLjQ1IDIwLjQ1aC0zLjU1di01LjU3YzAtMS4zMy0uMDItMy4wNC0xLjg1LTMuMDQtMS44NSAwLTIuMTQgMS40NS0yLjE0IDIuOTR2NS42N0g5LjM0VjloMy40MXYxLjU2aC4wNWMuNDgtLjkgMS42NC0xLjg1IDMuMzctMS44NSAzLjYgMCA0LjI3IDIuMzcgNC4yNyA1LjQ1djYuMjlaTTUuMzQgNy40M2MtMS4xNCAwLTIuMDYtLjkyLTIuMDYtMi4wNiAwLTEuMTQuOTItMi4wNiAyLjA2LTIuMDYgMS4xNCAwIDIuMDYuOTIgMi4wNiAyLjA2IDAgMS4xNC0uOTIgMi4wNi0yLjA2IDIuMDZ6TTcuMTIgMjAuNDVIMy41NlY5aDMuNTZ2MTEuNDV6Ii8+PC9zdmc+" alt="LinkedIn">
</a>&nbsp;

<br>

<sub>Built by <a href="https://silency.io?utm_source=github&utm_medium=readme&utm_campaign=probabilistic-threat-modeling">Silency Technologies</a></sub>
<br>
<sub>&copy; 2026 Silency Technologies. All rights reserved.</sub>

<br><br>

</div>
