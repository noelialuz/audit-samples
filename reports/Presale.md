# Audit Report — Presale.sol

**Auditor:** Noelia Fernández (lead) + AI audit agents (assisted review)
**Scope:** `Presale.sol` (multi-phase token presale: USDT/USDC/ETH purchases, Chainlink ETH/USD pricing, blacklist, claim)
**Pragma:** `0.8.35` — checked arithmetic
**Method:** static analysis + call-sequence PoCs (Foundry)
**Assumptions:** sale token is a standard ERC20; price feed is Chainlink's official ETH/USD aggregator (8 decimals).

---

## Findings Summary

| ID | Title | Severity | Lines |
|----|-------|----------|-------|
| M-1 | `checkCurrentPhase` can set `currentPhase = 3` → `phases[3]` index out of bounds → purchase DoS | **Medium** | L58–L65, L80, L99 |
| M-2 | Chainlink price feed used without staleness/negativity/round validation | **Medium** | L122–L126 |
| L-3 | Stablecoin pricing math assumes 6-decimal stablecoins; naive decimals handling | **Low** | L78–L79 |
| I-4 | No per-user purchase cap; global `maxSellingAmount` only | **Informational** | L82–L83, L102–L103 |

---

## [M-1] Phase index out-of-bounds bricks purchases after the last-phase threshold

**Severity:** Medium (High if the last phase is expected to be freely sellable)
**Lines:** L58–L65 (`checkCurrentPhase`), L80 / L99 (`phases[currentPhase][1]` reads)

**Description:**
```solidity
if((totalSold + amount_ >= phases[currentPhase][0] || (block.timestamp >= phases[currentPhase][2])) && currentPhase < 3) {
    currentPhase++;
    ...
}
```
`phases` is `uint256[][3]` (valid indices 0, 1, 2). When the contract is in the **third** phase (`currentPhase == 2`) and that phase's token cap or end time is reached, the condition `currentPhase < 3` is still **true**, so `currentPhase` becomes `3`. Every subsequent purchase then reads `phases[3][...]` → **panic: index out of bounds**, reverting `buyWithStable`/`buyWithEther`.

**Impact:**
Once the last phase's cap (or end time) is hit, **no one can buy anymore** even if `totalSold < maxSellingAmount` — the remaining allocation is stuck unsold. This is a DoS on the sale's final leg and also breaks `getEtherPrice`-based flows that read the phase price afterward.

**PoC (Foundry sketch):**
```solidity
// 3 phases: [10k, 0.005, t1], [10k, 0.01, t2], [10k, 0.015, t3]
// Fill phase 3 cap:
vm.warp(t3_end); // triggers last-phase threshold
// user buys → checkCurrentPhase sets currentPhase = 3 → next buy reverts (panic 0x32)
```

**Remediation:**
Cap the increment (`if (currentPhase < 2) currentPhase++;`) or restructure the phase model so the last phase never advances (`currentPhase < phases.length - 1`).

---

## [M-2] Chainlink feed not validated (staleness / negative price / round completeness)

**Severity:** Medium
**Lines:** L122–L126 (`getEtherPrice`)

**Description:**
```solidity
(, int256 price,,,) = IAggregator(dataFeedAddress).latestRoundData();
price = price * (10 ** 10);
return uint256(price);
```
The call discards `updatedAt` and `answeredInRound`, and doesn't check `price > 0`:
- **Stale/zero price:** `usdValue = msg.value * getEtherPrice() / 1e18` → 0 → the buyer **pays ETH and receives 0 tokens** (`tokenAmountToReceive = 0`), while the ETH is forwarded to `fundsReceiverAddress`. Funds lost.
- **Negative price** (faulty/compromised round): casting `int256` → `uint256` **reverts** in 0.8 → `buyWithEther` DoS.

**Remediation:**
Validate the round: `require(answeredInRound >= roundID, "stale")`, `require(updatedAt > block.timestamp - heartbeat, "stale")`, `require(price > 0, "invalid")` before scaling.

---

## [L-3] Stablecoin decimals handled naively

**Severity:** Low
**Lines:** L78–L79 (`buyWithStable`)

**Description:**
The formula special-cases 18-decimals vs "everything else" via `amount * 10**(18 - decimals) * 1e6 / price`. For a non-18, non-6 stablecoin the math silently diverges; the `1e6` (USD-cents scaling) assumption is hard-coded to 6-decimal stablecoins (USDT/USDC) and would misprice others.

**Remediation:**
Derive both decimals from the token (`ERC20(token).decimals()`) and normalize explicitly, with a `require` on allowed tokens.

---

## [I-4] No per-user allocation cap

**Severity:** Informational
**Lines:** L82–L83, L102–L103

Only the global `maxSellingAmount` bounds purchases; a single user can consume an entire phase allocation. Depending on the sale's goals this may be by design; if not, add per-user caps per phase.