# Audit Report — AuctionHouse.sol

**Auditor:** Noelia Fernández (lead) + AI audit agents (assisted review)
**Scope:** `AuctionHouse.sol` (ERC20 bidding auction, practice target)
**Pragma:** `^0.8.20` — checked arithmetic
**Method:** static analysis + call-sequence PoCs (Foundry)
**Assumptions:** bidding token is a standard ERC20 unless noted.

---

## Findings Summary

| ID | Title | Severity | Lines |
|----|-------|----------|-------|
| H-1 | Double refund on outbid: immediate transfer + `pendingRefunds` accrual → token drain | **High** | L27–L34 |
| M-2 | CEI violation in `bid()`: external transfer before state update (reentrancy window with hook tokens) | **Medium** | L27–L34, L36–L38 |
| L-3 | Ignored `transfer`/`transferFrom` return values | **Low** | L33, L37, L56 |
| I-4 | `endAuction()` transfers only `highestBid`; intermediate refunds remain claimable (by design, but no deadline) | **Informational** | L50–L57 |

---

## [H-1] Double refund on outbid allows draining the contract's token balance

**Severity:** High
**Lines:** L27–L34 (`bid()`)

**Description:**
When a new bid outbids the current `highestBidder`, the function does TWO things with the previous bid:
1. It **adds** `highestBid` to `pendingRefunds[highestBidder]` (for a later `claimRefund()`).
2. It **immediately transfers** `highestBid` back to that same bidder.

The outbid loser therefore receives their refund twice: once instantly (the `transfer`) and once later via `claimRefund()` using the accrued `pendingRefunds`.

**Impact:**
Any bidder can be outbid, then call `claimRefund()` and withdraw the same amount a second time. Repeating bid/outbid cycles drains the contract's `biddingToken` balance beyond what was ever deposited.

**PoC (Foundry sketch):**
```solidity
// Bob bids 100. Attacker bids 101 → Bob receives 100 (transfer) AND pendingRefunds[Bob] = 100.
vm.prank(bob); auctionHouse.bid(100);
vm.prank(attacker); auctionHouse.bid(101);
// Bob claims again:
vm.prank(bob); auctionHouse.claimRefund(); // +100 more → Bob nets 200 for a 100 deposit
```

**Remediation:**
Pick ONE refund mechanism: either refund instantly (no `pendingRefunds` accrual) or accrue for `claimRefund()` (no instant transfer). If both are desired, the refund path must be exclusive (e.g., only accrue when the transfer fails).

---

## [M-2] CEI violation in `bid()` — external calls before state update

**Severity:** Medium (Low with standard ERC20)
**Lines:** L27–L34 (refund `transfer`), L36–L38 (state update after `transferFrom`)

**Description:**
`bid()` performs external calls (`transfer` to the previous bidder, `transferFrom` from the new bidder) **before** updating `highestBidder`/`highestBid`. With a token that has transfer hooks (ERC-777, malicious ERC-20), the previous bidder can re-enter `bid()` while the state still points at them as `highestBidder`, with amount/highestBid inconsistent.

**Impact:**
Reentrancy-dependent manipulation of bid state; not exploitable with standard ERC20 (no callbacks), which is why this is Medium/Low. Combined with H-1 it amplifies the drain.

**Remediation:**
Follow CEI: update `highestBidder`/`highestBid` before any external call, and/or add a `ReentrancyGuard`.

---

## [L-3] Ignored return values on `transfer`/`transferFrom`

**Severity:** Low (Medium if non-standard tokens in scope)
**Lines:** L33, L37, L56

**Description:**
Return booleans of `transfer`/`transferFrom` are not checked. Tokens that don't revert on failure (e.g., older USDT style) or that take fees (fee-on-transfer) silently desync the recorded `highestBid`/`pendingRefunds` from the actual balance received.

**Remediation:**
Use `SafeERC20.safeTransfer`/`safeTransferFrom`.

---

## [I-4] No auction deadline

**Severity:** Informational
**Lines:** L50–L57

The auction can only end via `endAuction()` (beneficiary-only) and has no time limit. A stalled auction keeps bidders' funds locked indefinitely. Consider a deadline after which `endAuction()` can be called by anyone.