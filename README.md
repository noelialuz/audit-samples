# 🔍 Smart Contract & AI-Agent Security — Research Samples

> **Author:** Noelia Fernández (noneluzdeveloper)
> **Status:** Practice & self-directed research — educational purposes
> **Purpose:** Selected audit reports and security-research artifacts produced during self-directed study. Contracts in scope were intentionally vulnerable practice targets; findings are real and reproduced.

## 📁 Contents

| File | Target | Focus |
|---|---|---|
| `reports/YieldVault.md` | YieldVault (reward vault, "oracle" price) | Oracle manipulation, reward accounting, CEI, emission loss |
| `reports/AuctionHouse.md` | AuctionHouse (ERC20 bidding) | Double-refund accounting bug, CEI ordering, return-value handling |
| `reports/Presale.md` | Presale (multi-phase token sale) | Phase-index DoS, Chainlink feed validation, decimals math |
| `AI_AGENT_PIPELINE.md` | AI-agent security research | Agent-driven audit workflow + agent pentest harness (prompt injection, tool misuse, wallet permissions) |

## 🛠️ Tooling used
- Solidity 0.8.x · Foundry (`forge test`, fuzzing setup) · Slither (static analysis)
- Python 3 (PoC scripting, agent harnesses, no-dependency)
- AI agents as audit assistants (code review, pattern detection, on-chain analysis, PoC dev)

## ⚖️ Disclaimer
These are **practice audits** on intentionally vulnerable contracts (training drills). They are not commissioned audits, and the targets are not production systems. Severity ratings follow Code4rena/CodeHawks conventions.