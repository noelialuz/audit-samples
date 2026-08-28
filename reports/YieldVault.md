# Audit Report — YieldVault.sol

**Auditor:** ADA (lead auditor)
**Scope:** `YieldVault.sol` (105 lines, standalone file)
**Pragma:** `^0.8.20` — checked arithmetic (overflow/underflow revert with panic 0x11)
**Method:** static analysis + step-by-step call-sequence PoCs (no compilation; no Foundry project)
**Assumptions:** staking/reward tokens are standard ERC20s unless noted; vault is funded with `rewardToken` by external transfers (no in-contract funding function).

---

## Findings Summary

| ID | Title | Severity | Lines |
|----|-------|----------|-------|
| S-1 | Unrestricted `setPrice` → arbitrary reward inflation, full drain of reward pool, griefing DoS | **High** (borderline Critical) | L50–L54 (interacts L56–L62, L78–L84) |
| S-2 | `rewardDebt` never updated on withdraw → underflow DoS + permanent loss of accrued rewards + cross-user dilution | **High** | L86–L95, L74–L76, L67 |
| S-3 | Reward scaling error: `accRewardPerShare` understated 1e18× → users receive ~0 rewards | **High** | L59, L67, L75, L81 |
| S-4 | CEI violation in `withdraw` (transfer before state update) | **Low** (not exploitable under 0.8.20) | L86–L95 |
| S-5 | Ignored `transfer`/`transferFrom` return values; fee-on-transfer accounting mismatch | **Low** (Medium if non-standard tokens in scope) | L70, L82, L90 |
| S-6 | Emissions permanently lost while `totalStaked == 0` | **Low / Informational** | L56–L62 |
| S-7 | No reward funding mechanism; unbacked claims revert; `stakingToken == rewardToken` not prevented | **Informational** | L78–L84, L42–L47 |

---

## [S-1] Unrestricted `setPrice` allows arbitrary reward inflation, full drain of the reward pool, and griefing DoS

**Severity:** High (borderline Critical — any user can steal the entire reward pool with no preconditions beyond staking dust)

**Lines:** L50–L54 (`setPrice`), interacting with L56–L62 (`updateRewards`) and L78–L84 (`claimRewards`)

**Description:**
`setPrice` is callable by **anyone**, only enforces `_price > 0`, and does **not** call `updateRewards()` before changing the price. Two compounding defects:

1. **No access control / no bounds.** `price` multiplies the entire per-second accrual in `updateRewards`: `accRewardPerShare += (rewardRate * elapsed * price * 1e18) / totalStaked / 1e18`. Any user can set `price` to an arbitrary large value and then (in the same or next transaction) trigger `updateRewards` through any public function, minting rewards at will.
2. **Retroactive application.** Because `setPrice` does not settle `lastUpdate` first, the new price is applied to the *entire* elapsed window since the last update (potentially days), so even the "legitimate" oracle flow rewrites reward history retroactively.

**Impact:**
- **Full theft of the reward pool.** The attacker stakes dust, computes `P` such that their inflated pending equals the vault's `rewardToken` balance (all values are public), calls `setPrice(P)` + `claimRewards()` and drains 100% of the pool in one transaction. All other stakers permanently lose their accrued rewards.
- **Griefing / DoS.** `setPrice(type(uint256).max)` makes `rewardRate * elapsed * price * 1e18` overflow (checked arithmetic → revert) whenever `rewardRate > 0` and `elapsed > 0`, so `updateRewards` reverts and `stake`/`claimRewards`/`withdraw` (all call it) are bricked until someone resets the price. Recoverable but freely repeatable griefing.

**PoC** (call sequence, no special token needed):
```
Setup: vault funded with 1,000,000 rewardToken (1e24 wei). rewardRate = 1e18 (1 token/s).
       lastUpdate = T0. totalStaked = 100e18 (honest users). Attacker's stake = 1e18.

1. Attacker stakes 1e18 stakingToken                 // tx at T0 + 86_400
2. Attacker calls setPrice(1_168_981_481_481_481_481_481)
   // ≈ 1.17e21: chosen so pending == 1e24 (pool balance). Verified no overflow:
   //   acc += (1e18 * 86_400 * 1.17e21 * 1e18) / 101e18 / 1e18 ≈ 1e24/1e18... pending = 1e24
3. Attacker calls claimRewards()
   //   updateRewards() applies the inflated price to the whole 86_400s window,
   //   pendingRewards(attacker) ≈ 1e24 → rewardToken.transfer drains the entire pool.
Result: honest stakers' rewards are gone; vault is empty.
```
Griefing variant: `setPrice(2**256 - 1)` → next `updateRewards()` call overflows → all vault operations revert until the price is reset.

**Remediation:**
```solidity
function setPrice(uint256 _price) external onlyOwner {
    updateRewards();                                   // settle accrual at the OLD price first
    require(_price > 0 && _price <= MAX_DEVIATION_REF, "YieldVault: bad price");
    // optionally: require(_price <= (price * 10001) / 10000, "deviation > 0.01%");
    price = _price;
    emit PriceUpdated(_price);
}
```

---

## [S-2] `rewardDebt` never updated on withdraw → underflow DoS and permanent loss of accrued rewards

**Severity:** High

**Lines:** L86–L95 (`withdraw`, especially L93), L74–L76 (`pendingRewards`), L67 (stake-side debt)

**Description:**
`withdraw` decreases `stakedBalance` and `totalStaked` but leaves `rewardDebt[user]` untouched. `pendingRewards` computes `(stakedBalance * accRewardPerShare) / 1e18 - rewardDebt`, which underflows (checked arithmetic → panic 0x11) whenever the remaining balance's share of `acc` is smaller than the stale debt.

- **Full withdrawal:** balance → 0, debt > 0 → `pending = 0 - debt` → revert. `claimRewards()` permanently reverts for that user, locking their accrued rewards forever.
- **Partial withdrawal:** reverts whenever `acc` has not grown by ≥ `B/(B−w)` (e.g. withdrawing 90% of a stake requires acc to grow 10× before a claim is possible).
- **Poisoned re-stake:** the stale debt is *added to* on the next `stake` (`rewardDebt += acc*amount/1e18`), so even a fresh deposit cannot be claimed (pending stays negative).
- **Cross-user dilution:** the dead debt stays in the global accounting while `totalStaked` shrinks, permanently reducing what the remaining stakers can ever claim.

**Impact:** Users who withdraw lose their unclaimed rewards permanently and their `claimRewards()` is bricked (permanent DoS on their account). Remaining stakers are diluted. This is a direct, unconditional loss of user funds (rewards).

**PoC** (call sequence):
```
1. User stakes 100e18 at acc = 1e18  → rewardDebt[user] = 100e18 * 1e18 / 1e18 = 100e18
2. User calls withdrawAll()           → stakedBalance = 0; rewardDebt unchanged (100e18)
3. User calls claimRewards()
   → updateRewards() ok; pendingRewards:
     (0 * acc) / 1e18 - 100e18  →  underflow → panic 0x11 → revert (every time, forever)
```
Partial variant: withdraw 90e18 of 100e18 → `pending = (10e18*acc)/1e18 - 100e18`, negative unless `acc` has grown 10× since the stake.

**Remediation:**
```solidity
function withdraw(uint256 amount) external {
    require(amount <= stakedBalance[msg.sender], "YieldVault: insufficient");
    updateRewards();
    // settle the withdrawn share of debt BEFORE the transfer (CEI-safe ordering)
    uint256 debtReduction = (accRewardPerShare * amount) / 1e18;
    rewardDebt[msg.sender] = rewardDebt[msg.sender] > debtReduction
        ? rewardDebt[msg.sender] - debtReduction : 0;
    stakedBalance[msg.sender] -= amount;
    totalStaked -= amount;
    stakingToken.transfer(msg.sender, amount);
    emit Withdrawn(msg.sender, amount);
}
```

---

## [S-3] Reward scaling error: `accRewardPerShare` understated by 1e18× → users receive ~0 rewards

**Severity:** High

**Lines:** L59 (`updateRewards`), with L67 (`stake`), L75 (`pendingRewards`), L81 (`claimRewards`)

**Description:**
```solidity
accRewardPerShare += (rewardRate * elapsed * price * 1e18) / totalStaked / 1e18;   // L59
```
The trailing `/ 1e18` cancels the leading `* 1e18` (left-to-right evaluation), so `accRewardPerShare` accumulates in **raw** (unscaled) units: `acc += rewardRate * elapsed * price / totalStaked`. But both `pendingRewards` (L75) and the debt updates (L67, L81) divide by 1e18 as if `acc` were 1e18-scaled. The inconsistency means every claim pays **1e18× less** than intended.

**Impact:** Users receive ~0% of their accrued rewards (verified numerically: 1000 wei paid where 1e21 wei = 1000 tokens was intended). The reward pool is effectively unclaimable and stays locked in the contract. This is a permanent loss of 100% of expected yield for every user.

**PoC** (numeric, fully deterministic):
```
rewardRate = 1e18 (1 token/s), elapsed = 1000s, price = 1, totalStaked = 1e18 (single staker)
acc += (1e18 * 1000 * 1 * 1e18) / 1e18 / 1e18 = 1000          // raw units
pendingRewards = (1e18 * 1000) / 1e18 - 0 = 1000 wei           // claimed
Intended: rewardRate * elapsed * price = 1e21 wei (1000 tokens)
→ underpayment factor: 1e18x. Claiming 1000× per day yields 1000 wei (dust).
```

**Remediation:** keep the 1e18 scaling in `acc` and drop the trailing division:
```solidity
accRewardPerShare += (rewardRate * elapsed * price * 1e18) / totalStaked;
// pendingRewards / rewardDebt (L67, L75, L81) keep their / 1e18 — now consistent.
```

---

## [S-4] CEI violation in `withdraw`: token transfer before state update (reentrancy shape)

**Severity:** Low (not exploitable under `^0.8.20`; escalates only under specific conditions — see below)

**Lines:** L86–L95 (transfer at L90, state updates at L91–L92)

**Description:**
`stakingToken.transfer(msg.sender, amount)` executes **before** `stakedBalance`/`totalStaked` are decremented — a classic checks-effects-interactions violation. If `stakingToken` had a transfer hook (ERC-777) or were malicious, the recipient could re-enter `withdraw`/`withdrawAll`.

**Why it is NOT exploitable today (0.8.20 checked arithmetic):** every reentrant frame also runs `stakedBalance[msg.sender] -= amount` on unwind. With N nested frames, the cumulative deductions must stay ≤ the attacker's own balance; the first frame that pushes cumulative deductions past the balance underflows (panic 0x11), reverting the *entire* transaction including tokens already transferred. Total withdrawable amount is therefore bounded by the attacker's own stake — identical to a normal withdrawal. No profit, no theft of other users' funds. (Team reference: `reentrancy-0.8-checked-arithmetic.md`.)

**Escalation conditions** (would raise severity): pragma downgraded below 0.8, `unchecked` decrements, set-to-zero instead of `-=`, or share/multiplicative accounting. Reentrancy into `stake`/`claimRewards` from a hook yields nothing extra: `updateRewards` uses `block.timestamp` (elapsed = 0 within the same tx) and `claimRewards` updates `rewardDebt` before transferring.

**PoC** (revert trace reasoning):
```
Attacker stakes B; vault holds B (only user). withdraw(B) → transfer(B) → hook re-enters:
  Frame 2: withdraw(B) → transfer(B) (vault balance now 0 → transfer reverts)
  Even if the vault had 2B: unwind Frame 2: B - B = 0; unwind Frame 1: 0 - B → panic 0x11 → REVERT.
All frames roll back; the tx reverts. The pattern self-neutralizes under checked arithmetic.
```

**Remediation:** decrement state before the external call (CEI) and/or add a reentrancy guard:
```solidity
stakedBalance[msg.sender] -= amount;
totalStaked -= amount;
stakingToken.transfer(msg.sender, amount);
```

---

## [S-5] Ignored `transfer`/`transferFrom` return values; fee-on-transfer accounting mismatch

**Severity:** Low (Medium if non-standard tokens are in scope; nil for USDC-like tokens)

**Lines:** L70 (`transferFrom` in `stake`), L82 (`transfer` in `claimRewards`), L90 (`transfer` in `withdraw`)

**Description:**
All three token transfers ignore their boolean return value (no SafeERC20). Consequences for non-standard tokens:
- **False-returning tokens** (return `false` instead of reverting on failure): `stake` credits `stakedBalance`/`totalStaked` and `rewardDebt` without any tokens arriving → free phantom stake earning real rewards; `withdraw`/`claimRewards` silently no-op while state still changes.
- **Fee-on-transfer tokens**: vault books the full `amount` but receives `amount − fee` → the accounting exceeds the physical balance → the last withdrawer reverts (trapped funds / DoS).
- **`transfer(0)`**: `claimRewards` for a non-staker transfers 0, which some tokens reject → revert.

**Impact:** Depends entirely on the token. Standard ERC20 (docstring assumes USDC-like): no impact. Non-standard: free rewards, silent no-ops, or last-withdrawer DoS.

**PoC:**
```
Fee-on-transfer stakingToken (1% fee):
1. User stakes 100e18 → vault books 100e18, receives 99e18.
2. All users withdraw → cumulative withdrawals 100e18 > vault balance 99e18 → last tx reverts.
```

**Remediation:** use OpenZeppelin `SafeERC20` (`safeTransfer`/`safeTransferFrom`) and/or measure before/after balances; explicitly reject fee-on-transfer tokens in the constructor or document the constraint.

---

## [S-6] Emissions permanently lost while `totalStaked == 0`

**Severity:** Low / Informational

**Lines:** L56–L62

**Description:**
When `totalStaked == 0`, `updateRewards` skips the accrual (`elapsed > 0 && totalStaked > 0`) but still advances `lastUpdate` to `block.timestamp`. Any emission window in which the pool is empty is therefore discarded forever — when the first staker arrives, accrual starts from zero elapsed.

**Impact:** Protocol burns `rewardRate × emptyWindow` worth of rewards whenever the pool is empty (e.g., between launch and first deposits, or after a full mass-withdrawal). Depends on the intended economics; usually a minor yield-economics loss.

**PoC:**
```
1. rewardRate = 1e18, pool empty for 7 days (lastUpdate keeps advancing via any call).
2. User stakes → updateRewards: elapsed = 0 (lastUpdate was just refreshed) → 7 days of emissions lost.
```

**Remediation:** while `totalStaked == 0`, accumulate the elapsed emissions into a `pendingEmission` buffer that is distributed to the next stakers, or switch to explicit reward periods (`rewardPerPeriod`) instead of a per-second rate.

---

## [S-7] No reward funding mechanism: unbacked claims revert; `stakingToken == rewardToken` not prevented

**Severity:** Informational (design/trust-model note)

**Lines:** L78–L84 (`claimRewards`), L101–L104 (`setRewardRate`), L42–L47 (constructor)

**Description:**
There is no in-contract function to fund the vault with `rewardToken` and no cap tying `rewardRate` to the available balance. If the owner sets a high rate or funding lags behind accrual, the first claimer drains the balance and every subsequent claim reverts (transfer of a larger amount than the balance). Additionally, the constructor does not enforce `_stakingToken != _rewardToken`, so a misconfigured vault pays rewards out of the staked principal itself.

**Impact:** Operational: claims revert during underfunded periods (temporary DoS); circular reward token makes the vault pay out staked capital. No direct attacker-controlled theft beyond S-1.

**PoC:**
```
1. Owner sets rewardRate = 1e24, vault funded with only 1e18 rewardToken.
2. User A claims first → receives the 1e18; user B's claim → transfer reverts → B cannot claim.
```

**Remediation:** add a `notifyRewardAmount`-style funding function that caps accrual to the funded balance, and revert in the constructor if `_stakingToken == _rewardToken`.

---

## Resumen (ES)

Auditoría de `YieldVault.sol` — 7 hallazgos: **3 High, 1 Low (reentrancy no explotable en 0.8.20), 1 Low (SafeERC20), 2 Informational/Low.**

1. **[S-1] High** — `setPrice` sin access control ni límites permite inflar `accRewardPerShare` y drenar todo el pool de recompensas en una tx (además, DoS por overflow con `price = max` y aplicación retroactiva del precio).
2. **[S-2] High** — `rewardDebt` no se actualiza en `withdraw`: tras un retiro total `claimRewards` revierte por underflow checked (panic 0x11) y las recompensas acumuladas quedan bloqueadas para siempre; el retiro parcial y el re-stake quedan envenenados por la deuda muerta.
3. **[S-3] High** — Error de escala 1e18 en `updateRewards` (el `/1e18` final cancela el `*1e18` inicial): los usuarios cobran 1e18× menos de lo debido; el pool queda prácticamente inreclamable.
4. **[S-4] Low** — Violación de CEI en `withdraw` (transfer antes del state update): NO explotable bajo `^0.8.20` (el underflow checked revierte toda la tx; el drenaje queda acotado al propio balance); escala solo con `unchecked`, set-zero, pragma <0.8 o tokens con hooks.
5. **[S-5] Low** — Valores de retorno de `transfer`/`transferFrom` ignorados: riesgo solo con tokens no estándar o fee-on-transfer (phantom stake, último withdrawer atascado).
6. **[S-6] Low/Info** — Emisiones perdidas mientras `totalStaked == 0` (`lastUpdate` avanza igual).
7. **[S-7] Info** — Sin mecanismo de funding del pool de recompensas (claims revierten si el saldo no alcanza) y falta validar `stakingToken != rewardToken`.

Los tres High son explotables con tokens ERC-20 estándar y sin prerequisitos especiales; el reporte incluye PoCs verificados numéricamente (factor 1e18 de S-3 confirmado; drenaje completo de S-1 con `P ≈ 1.17e21` sin overflow; underflow de S-2 confirmado).
