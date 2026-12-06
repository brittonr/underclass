# 0028 - Concurrent Refresh Deduplication and Stale Rejection Guard

## Status

Accepted

## Context

On 2026-12-06, the sole active ChatGPT/Codex subscription (`openai@robitzs.ch`, `promax` plan) was
stranded in `auth_error` while its refreshed access token remained valid (a concurrent retry on the
same account succeeded 470 ms later, and background usage polls kept succeeding every two minutes at
30% weekly utilization).

Three related defects in the OAuth refresh path combined to create this failure mode:

1. **Concurrent 401/403 refresh storm**: `attempt_account` called `TokenManager::force_refresh` on
   any `401` or `403`. `force_refresh` serialized calls per account with a mutex, but did not check
   whether the stored access token had already changed while a request waited for the lock. When
   multiple concurrent requests hit `401` on token `T1`, request A rotated `T1 -> T2` and retried
   with `T2`, while request B (which had also failed with `T1`) acquired the lock next and rotated
   `T2 -> T3`. OpenAI rejected request A's retry with `401 authentication_error`, and because
   request A had already consumed its one retry, it reported `Outcome::AuthFailed` and stranded the
   account in `auth_error` even though `T3` was valid.
2. **Concurrent proactive refresh storm**: `TokenManager::access_token` checked
   `PROACTIVE_REFRESH_MARGIN_MS` outside the lock and called `force_refresh`, which skipped freshness
   checks under the lock. Concurrent requests arriving within the margin each performed a full
   rotation back to back.
3. **Unconditional `AuthFailed` on stale tokens and transient issuer outages**:
   - If a request's retry failed with `401`/`403` because an independent rotation (ADR 0019
     scheduled rotation or ADR 0026 manual refresh) replaced its token while in flight, the proxy
     still marked the account `AuthError` even though the store already held a newer credential.
   - If the OAuth issuer returned a network error, `429`, or `5xx` during a request-triggered
     refresh, `attempt_account` mapped every `TokenError` to `Outcome::AuthFailed`, contradicting
     ADR 0019's rule that transient issuer outages must not remove a working subscription.

## Decision

Keep `force_refresh` unconditional for explicit operator and scheduled rotations, and separate
compare-and-swap / freshness-checked request-path refreshes from it:

- **`TokenManager::access_token`** re-checks `token_is_fresh` after acquiring the per-account lock
  (`refresh_if_expiring`) so concurrent proactive refreshes coalesce into a single issuer call.
- **`TokenManager::refresh_after_rejection(account_id, rejected_token)`** acquires the per-account
  lock and checks `reuse_rotated_token`: if an issuer-refreshed backend already holds a different
  fresh access token in the store, it returns that token without contacting the issuer.
- **Stale rejection guard**: before `attempt_account` reports `Outcome::AuthFailed` on a post-refresh
  `401`/`403`, it checks `token_was_superseded` against the store. If the store already holds a
  different access token on an issuer-refreshed backend, the rejection is downgraded to
  `Outcome::Transient` so the account stays `Healthy`.
- **Transient issuer errors**: `TokenError::Transient` distinguishes network errors and `429`/`5xx`
  issuer statuses from permanent rejections (`400`/`401`/`403` or missing credentials). Transient
  refresh failures report `Outcome::Transient` and fail over without marking `AuthError`.

## Consequences

- Concurrent `401`/`403` bursts and proactive-expiry bursts perform at most one OAuth rotation per
  account instead of invalidating each other's newly minted tokens.
- Scheduled 24-hour rotations (ADR 0019) and manual refreshes (ADR 0026) can no longer race with
  in-flight retries to strand an account in `auth_error`.
- Transient OAuth issuer outages (`429`/`5xx`/network errors) fail over cleanly without requiring
  manual operator intervention.
- Genuine credential revocations (permanent issuer rejection or post-refresh `401`/`403` against the
  current stored token) still transition to `AuthError` as designed in ADR 0018.
