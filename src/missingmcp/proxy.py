from __future__ import annotations
import json
import time
import httpx
from starlette.responses import JSONResponse, Response, StreamingResponse
from . import store, security, telemetry
from .adapters.base import is_remote, is_local, SessionExpired
from .workers import WorkerStartError, WorkerCredentialsRejected
from .log import log, log_error, log_exc

# Upstream forward timeout for both strategies (parity with the TS proxy's 30s).
FORWARD_TIMEOUT_S = 30.0
# Retry-After on a 503 from a worker that couldn't be brought up. Long enough
# that a crash-looping worker isn't hammered, short enough that the user's next
# tool call lands after a transient fault has cleared.
WORKER_RETRY_AFTER_S = 10


def _mcp_tool(body) -> "str | None":
    """Extract the tool/method name from an MCP JSON-RPC request body for usage
    metrics — a tools/call name (e.g. get_activities) or the method (initialize,
    tools/list, ...). Returns None for empty/unparseable/batch bodies. Never
    inspects request arguments or data."""
    if not body:
        return None
    try:
        d = json.loads(body)
    except (ValueError, TypeError):
        return None
    if not isinstance(d, dict):
        return None
    method = d.get("method")
    if not isinstance(method, str):
        return None
    if method == "tools/call":
        name = (d.get("params") or {}).get("name")
        return name if isinstance(name, str) else "tools/call"
    return method


def _mcp_event(body, adapter_name: str) -> "tuple[str, dict] | None":
    """Map the JSON-RPC request to PostHog's canonical $mcp_* event + the
    property keys the built-in MCP analytics expects (the @posthog/mcp wire
    contract, docs/mcp-analytics/events). Only metadata leaves: tool name and
    clientInfo — never params/arguments (egress rule, spec ticket 03)."""
    if not body:
        return None
    try:
        d = json.loads(body)
    except (ValueError, TypeError):
        return None
    if not isinstance(d, dict):
        return None
    method = d.get("method")
    server = {"$mcp_server_name": f"missingmcp-{adapter_name}", "adapter": adapter_name}
    if method == "tools/call":
        name = (d.get("params") or {}).get("name")
        if not isinstance(name, str):
            name = "tools/call"
        return "$mcp_tool_call", {"$mcp_tool_name": name, **server}
    if method == "initialize":
        info = ((d.get("params") or {}).get("clientInfo") or {})
        props = dict(server)
        if isinstance(info.get("name"), str):
            props["$mcp_client_name"] = info["name"]
        if isinstance(info.get("version"), str):
            props["$mcp_client_version"] = info["version"]
        return "$mcp_initialize", props
    if method == "tools/list":
        return "$mcp_tools_list", server
    return None


def _capture_mcp(event, key: str, status: int, ttfb_ms: int, total_ms: int,
                 nbytes: int) -> None:
    name, props = event
    props = {**props, "$mcp_duration_ms": total_ms, "$mcp_is_error": status >= 400,
             "status": status, "ttfb_ms": ttfb_ms, "bytes": nbytes}
    if status >= 400:
        props["$mcp_error_status"] = status
    telemetry.capture(name, distinct_id=key, properties=props)


def resource_metadata_url(config, adapter_name) -> str:
    """RFC 9728 protected-resource metadata URL for an adapter's /mcp endpoint."""
    return f"{config.public_url}/.well-known/oauth-protected-resource/{adapter_name}/mcp"


async def authenticate(request, adapter_name, conn, rate,
                       resource_meta: "str | None" = None) -> "str | Response":
    """Resolve the Bearer token to an account key, or return the error Response.

    Every 401 carries the RFC 9728 challenge (`WWW-Authenticate: Bearer
    resource_metadata=...`) when `resource_meta` is given. MCP clients that
    discover OAuth only from that header (Cloudflare MCP server portals, for one)
    can't register without it; clients that also probe the well-known path work
    either way."""
    ip = request.client.host if request.client else "unknown"

    def unauthorized(error: str) -> JSONResponse:
        headers = {}
        if resource_meta:
            headers["WWW-Authenticate"] = f'Bearer error="{error}", resource_metadata="{resource_meta}"' \
                if error == "invalid_token" else f'Bearer resource_metadata="{resource_meta}"'
        return JSONResponse({"error": error}, status_code=401, headers=headers)

    def unauth_limited() -> bool:
        # Per-IP budget for traffic WITHOUT a valid Bearer token. Kept off the
        # hot path of a legitimate client (a valid token is governed by its own
        # tok:<hash> bucket alone) but still caps unauthenticated / token-guessing
        # floods — every distinct guess would otherwise get a fresh tok bucket.
        return not rate.check(f"unauth:{ip}", limit=30, window=60)

    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        if unauth_limited():
            return JSONResponse({"error": "rate_limited"}, status_code=429)
        return unauthorized("unauthorized")
    token_hash = store.hash_token(header[7:])
    if not rate.check(f"tok:{token_hash}", limit=60, window=60):
        return JSONResponse({"error": "rate_limited"}, status_code=429)
    found = store.account_key_for_token_hash(conn, token_hash)
    if found is None or found[0] != adapter_name:   # unknown, or belongs to another connector
        if unauth_limited():
            return JSONResponse({"error": "rate_limited"}, status_code=429)
        return unauthorized("invalid_token")
    return found[1]


def _worker_unavailable(adapter) -> JSONResponse:
    """The worker could not be brought up and the account's credentials are not
    the reason: it crashed, never answered /healthz, or no port was free. That is
    a server fault, so it gets 5xx like every other upstream fault here (502 on a
    forward error, 504 on a timeout) and a Retry-After, NOT the 401 re-auth
    challenge.

    The 401 is specifically for credentials that are dead until the user signs in
    again (`WorkerCredentialsRejected`, the local `SessionExpired`, a remote 401).
    Answering it for a crash tells the client its token is bad, and the client
    believes it: it discards a perfectly good session and re-runs authorization,
    which on garmin means a password login the user may not be able to complete
    (2026-12-02 — a 1.4s port collision cost a working connection that way).
    Sending every worker failure through one helper was the 2026-07-18 fix for
    the opposite bug: stale tokens returned 502, which clients retried forever
    because retrying could never help. Both halves are now routed on which it is."""
    x = adapter.display_name
    return JSONResponse(
        {"error": "worker_unavailable",
         "message": f"The {x} connector could not start just now. This is a "
                    f"problem on the server, not with your {x} account — your "
                    f"sign-in is still good. Please try again in a moment."},
        status_code=503,
        headers={"Retry-After": str(WORKER_RETRY_AFTER_S)},
    )


def _reauth_required(config, adapter) -> JSONResponse:
    """Stored upstream credentials are stale or gone — the worker rejected them
    and exited cleanly (worker strategy), the local server raised SessionExpired,
    the remote upstream rejected the injected credentials, or the account blob is
    missing. Answer 401 with the RFC 9728 resource-metadata challenge so the MCP
    client re-runs authorization and the user self-heals with a fresh sign-in. A
    502 here is a dead end: MCP clients don't recover from it and retry forever
    (oauth-client-lifecycle follow-up #2). A worker that failed for any OTHER
    reason is not this — see `_worker_unavailable`."""
    resource_meta = resource_metadata_url(config, adapter.name)
    challenge = (f'Bearer error="invalid_token", '
                 f'error_description="stored {adapter.display_name} session expired", '
                 f'resource_metadata="{resource_meta}"')
    # The one string an affected user reliably sees (clients surface it when the
    # tool call fails), so it carries the complete recovery instruction — what
    # "reconnect" concretely means and where to get help — not just the verb.
    # Only ~5% of users are at the keyboard when the 401 lands; the rest read
    # this hours later (garmin-token-lifecycle drop-off measurement).
    x = adapter.display_name
    return JSONResponse(
        {"error": "invalid_token",
         "message": f"Your {x} session expired. Please sign in to {x} again "
                    f"to reconnect — your MCP client will prompt you (in Claude: "
                    f"Settings → Connectors → {x}). "
                    f"Help: {config.public_url}/{adapter.name}"},
        status_code=401,
        headers={"WWW-Authenticate": challenge},
    )


async def handle_mcp(request, method, adapter, conn, manager, config, secret, rate) -> Response:
    t0 = time.monotonic()
    log("mcp-request", adapter=adapter.name, method=method,
        has_session=bool(request.headers.get("mcp-session-id")))
    auth = await authenticate(request, adapter.name, conn, rate,
                              resource_metadata_url(config, adapter.name))
    if isinstance(auth, Response):
        log("mcp-auth-rejected", method=method, status=auth.status_code)
        return auth
    key = auth

    if is_local(adapter.forward) and method != "POST":
        # stateless in-process server: no SSE listen stream, no sessions
        return JSONResponse({"error": "method_not_allowed"}, status_code=405)

    body = await security.read_body_limited(request)
    if body is None:
        return JSONResponse({"error": "request_too_large"}, status_code=413)

    tokens = store.get_account_tokens(conn, adapter.name, key, secret)
    if tokens is None:
        # valid Bearer, but the account blob is gone → re-authorize to self-heal
        return _reauth_required(config, adapter)

    tool = _mcp_tool(body)
    if tool:
        try:
            store.record_usage(conn, adapter.name, key, tool)
        except Exception:  # noqa: BLE001 - usage metrics must never break a request
            pass
    ph_event = _mcp_event(body, adapter.name)

    if is_local(adapter.forward):
        try:
            status, headers, payload = await adapter.forward.handle(conn, key, tokens, body)
        except SessionExpired:
            log_error("local-forward-auth-stale", adapter=adapter.name, account=key)
            return _reauth_required(config, adapter)
        except Exception as e:  # noqa: BLE001 - a local forward must never leak a raw 500
            log_exc("local-forward-error", e, adapter=adapter.name, account=key, tool=tool)
            return JSONResponse({"error": "bad_gateway"}, status_code=502)
        ms = int((time.monotonic() - t0) * 1000)
        log("mcp-response", adapter=adapter.name, account=key, tool=tool,
            status=status, ttfb_ms=ms, total_ms=ms, bytes=len(payload))
        if ph_event:
            _capture_mcp(ph_event, key, status, ms, ms, len(payload))
        return Response(payload, status_code=status, headers=headers)

    # --- strategy dispatch: where the upstream is and what extra headers it needs
    remote = is_remote(adapter.forward)
    if remote:
        url = adapter.forward.upstream_url
        extra_headers = adapter.forward.headers(tokens)
    else:
        try:
            log("worker-ensure-start", account=key)
            port = await manager.ensure_worker(key, tokens)
            log("worker-ensure-ok", port=port, account=key,
                ms=int((time.monotonic() - t0) * 1000))
        except WorkerCredentialsRejected as e:
            # The stored tokens went stale — same self-heal path as the local and
            # remote strategies (`*-forward-auth-stale`), so it's logged like them:
            # no traceback, and not an error the operator has to chase.
            log("worker-forward-auth-stale", adapter=adapter.name, account=key,
                error=str(e))
            return _reauth_required(config, adapter)
        except WorkerStartError as e:
            # A crash, an unhealthy start, or no free port: the account's
            # credentials are fine, the server isn't. 503 + Retry-After, so the
            # client comes back instead of throwing its session away.
            log_exc("worker-start-failed", e, error=str(e), account=key)
            return _worker_unavailable(adapter)
        url = f"http://127.0.0.1:{port}/mcp"
        extra_headers = {}

    upstream_headers = {}
    accept = request.headers.get("accept")
    if accept:
        upstream_headers["Accept"] = accept
    sid = request.headers.get("mcp-session-id")
    if sid:
        if not security.validate_session_id(sid):
            return JSONResponse({"error": "invalid_session_id"}, status_code=400)
        upstream_headers["Mcp-Session-Id"] = sid
    if method != "DELETE":
        upstream_headers["Content-Type"] = "application/json"
    upstream_headers.update(extra_headers)

    client = httpx.AsyncClient(timeout=httpx.Timeout(FORWARD_TIMEOUT_S))
    if not remote:
        # Mark the worker busy so reap_idle / _enforce_cap won't kill it mid-stream.
        # Paired with finish() on every exit path below.
        manager.request_started(key)
    finish = (lambda: None) if remote else (lambda: manager.request_finished(key))
    try:
        req = client.build_request(method, url, headers=upstream_headers,
                                   content=body if method != "GET" else None)
        upstream = await client.send(req, stream=True)
    except httpx.TimeoutException:
        await client.aclose()
        finish()
        log_error("mcp-timeout", adapter=adapter.name, account=key, tool=tool,
                  ms=int((time.monotonic() - t0) * 1000))
        return JSONResponse({"error": "gateway_timeout"}, status_code=504)
    except httpx.HTTPError as e:
        await client.aclose()
        finish()
        log_error("mcp-forward-error", error=type(e).__name__,
                  adapter=adapter.name, account=key, tool=tool,
                  ms=int((time.monotonic() - t0) * 1000))
        return JSONResponse({"error": "bad_gateway"}, status_code=502)
    ttfb_ms = int((time.monotonic() - t0) * 1000)   # request in → upstream headers out

    if remote and upstream.status_code in (401, 403):
        # The shared upstream rejected the injected credentials — don't stream
        # the raw 401/403 through; surface it like a worker start failure.
        log_error("remote-forward-auth-stale", adapter=adapter.name,
                  status=upstream.status_code, account=key)
        await upstream.aclose()
        await client.aclose()
        return _reauth_required(config, adapter)

    resp_headers = {}
    ct = upstream.headers.get("content-type")
    if ct:
        resp_headers["Content-Type"] = ct
    up_sid = upstream.headers.get("mcp-session-id")
    if up_sid:
        resp_headers["Mcp-Session-Id"] = up_sid

    async def stream():
        sent = 0
        try:
            async for chunk in upstream.aiter_raw():
                sent += len(chunk)
                yield chunk
        finally:
            await upstream.aclose()
            await client.aclose()
            finish()
            # The per-request latency record: ttfb_ms = gateway overhead +
            # upstream time to headers, total_ms includes streaming the body.
            total_ms = int((time.monotonic() - t0) * 1000)
            log("mcp-response", adapter=adapter.name, account=key, tool=tool,
                status=upstream.status_code, ttfb_ms=ttfb_ms,
                total_ms=total_ms, bytes=sent)
            if ph_event:
                _capture_mcp(ph_event, key, upstream.status_code,
                             ttfb_ms, total_ms, sent)

    return StreamingResponse(stream(), status_code=upstream.status_code, headers=resp_headers)
