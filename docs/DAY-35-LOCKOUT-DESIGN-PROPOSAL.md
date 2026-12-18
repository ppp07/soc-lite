# Account lockout: design options (proposal, no decision)

Status: **options and trade-offs only.** Nothing here is chosen or implemented. Written for owner review after the Day 35 security review ([DAY-35-AUTH-SECURITY-REVIEW.md](DAY-35-AUTH-SECURITY-REVIEW.md) items 2, 3, N2, N4).

## The problem in one paragraph

Today five consecutive wrong passwords lock **the account** for 15 minutes for *everyone*, including the real owner with the right password. Anyone who knows a username can therefore keep it locked at about five requests per 15 minutes from a single address, far below the per-IP limit. For the only administrator that means no administration until an operator uses the CLI. There is also no unlock action, and the failure counter never decays. Any fix trades **protection against password guessing** against **protection against lockout abuse**; they pull in opposite directions.

## Current baseline (for comparison)

Per-IP login throttle 10/min (IPv6 now per `/64`); per-account lock after 5 failures for 15 min; generic 401 for every failure; audit rows for failures and lockouts; recovery: admin CLI for administrators, or an admin sets a new password through the API (clears the lock).

## Options

| # | Option | How it works | Stops guessing? | Resists lockout abuse? | Costs and risks |
|---|---|---|---|---|---|
| A | **Per-IP throttling only** (what the throttle already does) | Limit attempts per address, no account state | Only from one address; many addresses bypass it | Fully: nobody can lock anybody | Weak alone against distributed guessing; a shared address (NAT, proxy) throttles innocent users |
| B | **IPv6-prefix throttling** (done on Day 35 for the existing throttles) | Group IPv6 by `/64` | Closes address rotation inside one prefix | Fully | Hosts sharing a `/64` share a budget; does nothing against many prefixes |
| C | **Per-account progressive delay** | After each failure the next attempt for that account waits longer (for example 1, 2, 4 ... up to a cap); success resets | Yes: guessing rate per account is bounded to a few per minute | Better than a hard lock: the owner is delayed, not excluded; but an attacker can still keep the delay at its cap, so the owner always waits the cap | Needs state and a clear "try again in N seconds" response (which must stay generic to avoid revealing the account exists); cap choice is the whole trade-off |
| D | **Temporary lockout (current)** | Hard lock for a fixed time after N failures | Yes | **No**: the abuse in the problem statement | Simple, predictable, audited; the weakest abuse resistance |
| D1 | **Temporary lockout keyed on (username, IP)** | The lock applies to failures from the same address (or `/64`) only | Per address; distributed guessing across addresses is limited only by the per-IP throttle and a global ceiling | **Good**: an attacker locks only their own address; the owner on another address is unaffected | Weaker against a botnet guessing one account from many addresses (needs a per-account velocity alarm or option C as a backstop); shared NAT means one bad actor locks the whole office for that account |
| D2 | **Lockout that a correct password from a *known* device or earlier session can pass** | Owner proves identity with a recent session cookie / device token | Yes | Good | Needs device identification: new state, new attack surface; most complex |
| E | **Administrative recovery** | An admin (or operator) unlocks or resets | n/a (response, not prevention) | Mitigates the impact | Needs an **unlock action** (audited) and UI; for the sole administrator it must stay a CLI operation, so it is not a complete answer alone |
| F | **Detection instead of prevention** | Keep soft limits; alert (existing `auth.*` detection rules) on many failures for one account | Observation only | Fully | Does not stop a fast guesser; relies on someone reading alerts. Fits a SOC product but is not a control by itself |

## Combinations worth comparing (not ranked)

- **B + C + E**: no hard lock; short growing delays per account, per-`/64` and per-address throttles, plus an audited unlock/reset. Best owner experience; delays are still an abuse lever at their cap.
- **B + D1 + F + E**: per-origin lock plus alerting plus recovery. Strong against lockout abuse; weaker against distributed guessing, mitigated by the strong password policy (12+ characters, deny-list) and Argon2id cost.
- **Keep D, add E and a counter decay**: smallest change: leaves the abuse in place but shortens how long it hurts and lets an admin end it.

## Abuse-resistance questions that decide the choice

1. Is the realistic adversary a **remote stranger** (lockout abuse matters most), a **botnet** (distributed guessing matters most), or an **insider** (neither addresses it)?
2. Must the **only administrator** always be able to sign in? If yes, the admin entrance needs different rules from analysts (for example D1 plus an out-of-band path), which interacts with the two sign-in pages.
3. How many users sit behind **shared addresses** (office NAT, VPN, proxy)? That decides whether D1's address key helps or hurts.
4. Is a **generic response** still required when a delay applies? (It should be: "try again later" must not reveal that the account exists.)
5. Do we want counters in **memory** (reset on restart, single worker, per ADR-0002) or persisted (survives restart; a write per failure)?

## Testing any option would need

Same-origin and cross-origin lock behaviour; the owner succeeds from another address while an attacker is locked; counter decay; timing parity between known and unknown usernames; concurrent failures (single winner on the lock transition, as today); audit rows for every transition; no change to the generic message; the unlock path (if any) audited and role-checked.

## Not decided here

The final design, thresholds, durations, and whether the administrator entrance gets special treatment. The Day 35 instruction was to prepare options only.
