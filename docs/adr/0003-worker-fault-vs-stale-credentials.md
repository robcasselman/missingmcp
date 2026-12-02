# A worker fault answers 503, not the 401 re-auth challenge

`handle_mcp` has two ways to fail before it ever reaches the upstream, and they
look alike in the code and nothing alike to the user:

- the account's stored upstream credentials are dead, and stay dead until the
  user signs in again — `WorkerCredentialsRejected` (the worker started, read
  the token file, printed "OAuth tokens not found … Exiting." and exited
  **cleanly**, rc=0), the local strategy's `SessionExpired`, a remote upstream's
  401/403, or no account blob at all;
- the worker could not be brought up for a reason that has nothing to do with
  the account — it crashed, it was OOM-killed, it never answered `/healthz`, no
  port was free.

The first group answers **401** with the RFC 9728 resource-metadata challenge
(`_reauth_required`). The second answers **503** with `Retry-After`
(`_worker_unavailable`), alongside the 502 and 504 the same handler already
returns for a forward error and an upstream timeout.

## Why they can't share a response

A 401 with that challenge is an instruction: *your token is no good, throw it
away and re-run authorization.* Clients obey it. That is exactly right when the
credentials really are dead, and it is how a user self-heals without an operator.

It is destructive when the credentials are fine. On 2026-12-02 a wedged garmin
worker was replaced, the replacement was handed the port its predecessor still
held for ~1.4s, failed to bind and exited rc=3. That raised `WorkerStartError`,
the proxy answered 401, and the MCP client discarded a working session and went
back for authorization — which on garmin means a password login against an
upstream that was rate-limiting the gateway's egress IP at the time. A socket
that took 1.4s too long to close cost a connection that then could not be
rebuilt for hours. The port race is fixed, but it was never the only way to
crash a worker.

## Why not keep 502 for everything

That was the original design, and it was wrong in the other direction. Stale
tokens returned 502 `<adapter>_session_expired`; clients retried it forever
(56 times for one account in the 2026-07-12..17 logs) because no amount of
retrying can refresh a credential. The 2026-07-18 fix routed every worker
failure through the 401 instead, which solved that case and created this one.
Both halves are now routed on which failure it actually is.

## Why 503 and not 502

503 plus `Retry-After` is the one that says *temporary, come back*. MCP SDKs
treat 429/502/503/504 as transient and back off rather than tear down the
session, and `Retry-After` gives them a floor instead of a guess. The body says
in plain words that the user's sign-in is still good, because that string is
often the only thing they see.

## Consequences

- The split lives in the `except` order in `handle_mcp`:
  `WorkerCredentialsRejected` (a `WorkerStartError` subclass) must be caught
  **before** `WorkerStartError`. Reordering them silently restores the old
  behavior.
- Only a **clean** rc=0 exit counts as stale credentials. A non-zero or
  signalled exit is a fault, which is also what keeps crashes loud in the ops
  alert instead of filed as routine re-auth noise.
- Log event names are unchanged (`worker-forward-auth-stale`,
  `worker-start-failed`) — operators query them in Railway.
- A client that retries a 503 against a genuinely crash-looping worker will keep
  getting 503. That is the honest answer; the alert on `worker-start-failed` is
  what gets it fixed.
