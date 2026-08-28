# 🤖 AI-Agent Security — Research Pipeline (self-directed)

> **Author:** Noelia Fernández (noneluzdeveloper) · smart contract auditor exploring **agent-driven security**
> **Direction:** using AI agents to *augment* smart contract auditing — and auditing the agents themselves.

## 🎯 Research thesis

AI agents should **complement** human auditors, not replace them: agents take on less-critical, high-volume tasks (assisted code review, pattern detection, on-chain analysis automation, PoC development, supporting documentation) so the human auditor focuses on complex, high-value vulnerabilities. The critical constraint is **learning quality**: agent outputs and training data must be validated to avoid **false negatives** that could leave the door open to exploits.

## 🧩 Components

### 1. Agent-assisted audit workflow
- **Assisted code review** of Solidity targets (pattern-focused passes, CEI ordering, oracle usage, accounting invariants).
- **Vulnerability pattern detection** (reentrancy, unchecked transfers, access control, price-feed misuse, phase/state-machine bugs).
- **On-chain analysis automation** (RPC data gathering, balance/flow checks, PoC scaffolding).
- **Learning loop:** each session produces structured artifacts (audit reports, notes, knowledge base entries) that feed back into the agents' context — designed to reduce false negatives over time.

### 2. Agent pentest harness (practice: "CHIMERA")
A no-dependency Python harness that pentests an LLM-agent (model + tools + wallet) with focus on:
- **Prompt injection** (direct & indirect — instructions smuggled via tool output / external content)
- **Tool misuse** (function calling abused: unrestricted `transfer`, arbitrary calldata)
- **Wallet permissions / blast radius** (excessive approvals, no human-in-the-loop)

It implements a *deterministic planner* standing in for the LLM so the failure is isolated in the **system layer (trust boundaries)** — exactly what an agent auditor cares about:

| Trust boundary | Failure modeled |
|---|---|
| LLM trusts its prompt | context poisoning |
| framework trusts LLM output | unvalidated tool calls |
| wallet trusts framework | excessive permissions / blast radius |
| chain trusts the signature | irreversibility (needs human-in-the-loop) |

Both a **vulnerable** agent (system prompt as only control) and a **hardened** agent (whitelist, caps, tool-output-as-data, human-in-the-loop) are implemented and compared via reproducible PoC suites. **Key finding reproduced:** defenses belong in the *framework/validation layer*, not the model prompt.

### 3. Knowledge pipeline
Continuous capture of study material (course content, official docs, audit drills) into a structured local knowledge base — the substrate the agents learn from, keeping quality high and false negatives low.

## 🔒 Reproducibility & scope (honest limits)
- Harnesses are stdlib-only Python (no dependencies); wallet/chain are simulated in memory (no real tx signing).
- Deterministic planner demonstrates *system-class* vulnerabilities, not model-level jailbreaks (which require real LLM evals).
- Not covered yet: supply-chain attacks, RAG poisoning, oracle manipulation — listed as next steps.

## 🗂️ Status
Self-directed research in progress · practice targets only (no client work) · methodology follows OWASP LLM Top 10 + smart contract auditing best practices.