import asyncio
import hashlib
import hmac
import json
import os
import time
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from datetime import UTC, date, datetime
from pathlib import Path
from uuid import uuid4

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import ValidationError
from redis.asyncio import Redis
from redis.exceptions import RedisError

from .inspection import AuditLog, Classifier, PromptInjectionClassifier, Telemetry
from .protocol import (
    BODY_LIMIT,
    ERROR_MESSAGES,
    PROTOCOL_VERSION,
    TOOLS,
    FirewallError,
    RpcRequest,
    StartRun,
    TicketMetadata,
    ToolCall,
    authorize_email,
)
from .state import RunState

SUPPORTED_VERSIONS = {PROTOCOL_VERSION, "2025-06-18", "2025-03-26"}
DESCRIPTIONS = {
    "read_ticket": "Read the active support ticket.",
    "lookup_internal_doc": "Read an authorized document for the active ticket.",
    "send_email": "Request delivery to authorized support recipients.",
}


def secret(name):
    file_name = os.environ.get(f"{name}_FILE")
    return Path(file_name).read_text(encoding="utf-8").strip() if file_name else os.environ[name]


def unique_object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("Duplicate object key")
    return value


def invalid_constant(_value):
    raise ValueError("Non-finite number")


async def read_json(request):
    if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
        raise FirewallError(-32600, "content_type")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > BODY_LIMIT:
            raise FirewallError(-32600, "body_too_large")
        data.extend(chunk)
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)
    except (ValueError, RecursionError):
        raise FirewallError(-32700, "parse_error") from None


def error_response(error, rpc_id=None, call_id=None, headers=None, status=200, *, notification=False):
    detail = {"rule": error.rule, "auto_retry": False}
    if call_id:
        detail["call_id"] = call_id
    payload = {"jsonrpc": "2.0", "error": {
        "code": error.code, "message": ERROR_MESSAGES[error.code], "data": detail,
    }}
    if not notification:
        payload["id"] = rpc_id
    return JSONResponse(payload, status_code=status, headers=headers)


class MetadataBatch:
    def __init__(self, downstream):
        self.downstream = downstream
        self.pending = []
        self.worker = None

    async def get(self, ticket_id, runtime):
        if len(self.pending) >= 64:
            raise FirewallError(-32050, "trusted_metadata")
        future = asyncio.get_running_loop().create_future()
        self.pending.append(({"ticket_id": ticket_id, "runtime": runtime}, future))
        if self.worker is None:
            self.worker = asyncio.create_task(self.flush())
        try:
            async with asyncio.timeout(2):
                result = await future
        except TimeoutError:
            raise FirewallError(-32050, "trusted_metadata") from None
        if result is None:
            raise FirewallError(-32001, "ticket_scope")
        return result

    async def flush(self):
        while self.pending:
            await asyncio.sleep(0.001)
            chunk, self.pending = self.pending[:32], self.pending[32:]
            batch = [(query, future) for query, future in chunk if not future.done()]
            if not batch:
                continue
            checks, futures = zip(*batch, strict=True)
            try:
                async with asyncio.timeout(2):
                    response = await self.downstream.post("/internal/metadata/batch", json={"checks": checks})
                response.raise_for_status()
                results = response.json()["results"]
                if not isinstance(results, list) or len(results) != len(futures):
                    raise ValueError("Invalid metadata batch size")
                rows = [TicketMetadata.model_validate(row) if row is not None else None for row in results]
            except (httpx.HTTPError, TimeoutError, ValueError, KeyError, TypeError):
                for future in futures:
                    if not future.done():
                        future.set_exception(FirewallError(-32050, "trusted_metadata"))
                continue
            for future, row in zip(futures, rows, strict=True):
                if not future.done():
                    future.set_result(row)
        self.worker = None


class Gateway:
    def __init__(
        self,
        state,
        downstream,
        audit,
        telemetry,
        runtime_tokens,
        operator_token,
        *,
        batch_metadata=False,
        classifier: PromptInjectionClassifier | None = None,
    ):
        self.state = state
        self.downstream = downstream
        self.audit = audit
        self.telemetry = telemetry
        self.classifier: PromptInjectionClassifier = classifier or Classifier()
        self.runtime_tokens = runtime_tokens
        self.operator_token = operator_token
        self.metadata_batch = MetadataBatch(downstream) if batch_metadata else None

    async def check_readiness(self) -> tuple[bool, dict[str, str]]:
        async def check_redis() -> str:
            try:
                async with asyncio.timeout(1.5):
                    return "ok" if await self.state.ping() else "error"
            except Exception:
                return "error"

        async def check_audit() -> str:
            try:
                async with asyncio.timeout(1.5):
                    await asyncio.to_thread(self.audit.check_writable)
                return "ok"
            except Exception:
                return "error"

        async def check_metadata() -> str:
            try:
                async with asyncio.timeout(1.5):
                    response = await self.downstream.get("/health")
                    response.raise_for_status()
                return "ok"
            except Exception:
                return "error"

        redis_ok, audit_ok, metadata_ok = await asyncio.gather(
            check_redis(), check_audit(), check_metadata(),
        )
        checks = {"redis": redis_ok, "audit": audit_ok, "metadata": metadata_ok}
        return all(value == "ok" for value in checks.values()), checks

    def runtime(self, authorization):
        for identity, token in self.runtime_tokens.items():
            if authenticated(authorization, token):
                return identity
        raise FirewallError(-32001, "runtime_auth")

    async def metadata(self, ticket_id, runtime):
        try:
            async with asyncio.timeout(2):
                response = await self.downstream.get(
                    f"/internal/tickets/{ticket_id}/metadata", params={"runtime": runtime},
                )
                if response.status_code == 404:
                    raise FirewallError(-32001, "ticket_scope")
                response.raise_for_status()
                return TicketMetadata.model_validate(response.json())
        except (httpx.HTTPError, ValueError, TimeoutError):
            raise FirewallError(-32050, "trusted_metadata") from None

    async def dispatch(self, tool, args, call_id):
        try:
            async with asyncio.timeout(2):
                response = await self.downstream.post("/mcp", json={
                    "jsonrpc": "2.0", "id": call_id, "method": "tools/call",
                    "params": {"name": tool, "arguments": args},
                })
                response.raise_for_status()
                payload = response.json()
                if payload.get("id") != call_id or payload.get("jsonrpc") != "2.0":
                    raise ValueError("Invalid upstream response")
                text = payload["result"]["content"][0]["text"]
                if not isinstance(text, str) or len(text) > 131_072 or payload["result"].get("isError"):
                    raise ValueError("Invalid downstream result")
                return text
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError, AttributeError, TimeoutError):
            if tool == "send_email":
                raise FirewallError(-32060, "DELIVERY_UNCERTAIN") from None
            raise FirewallError(-32050, "downstream_read") from None

    async def execute(self, runtime, call, rpc_id, call_id, started, timings):
        tool, run_id, original = call.name, str(call.meta.run_id), call.arguments
        status, score = "not_applicable", None

        async def audit(decision, rule):
            with self.telemetry.stage("audit", tool, timings):
                await self.audit.record(
                    run_id=run_id, call_id=call_id, tool=tool, decision=decision, rule=rule,
                    status=status, score=score, started=started, args=original,
                )

        async def inspect(text):
            with self.telemetry.stage("classifier", tool, timings):
                return await self.classifier.inspect(text)

        async def verify_metadata(run):
            with self.telemetry.stage("metadata", tool, timings):
                lookup = self.metadata_batch.get if self.metadata_batch else self.metadata
                if await lookup(run.ticket_id, runtime) != run.metadata:
                    raise FirewallError(-32001, "ticket_metadata_changed")

        async def guard_dispatch(run, send_key=""):
            with self.telemetry.stage("dispatch_guard", tool, timings):
                await run.act("dispatch", send_key, durable=bool(send_key))

        async def record_admission(run):
            await audit("admit", "snapshot_policy_passed")
            when = time.monotonic()
            if tool != "send_email":
                await guard_dispatch(run)
            return when

        try:
            async with AsyncExitStack() as resources:
                with self.telemetry.stage("run_lock_and_quota", tool, timings):
                    run = await resources.enter_async_context(self.state.locked(run_id, runtime, tool))
                status, score = run.classification
                try:
                    with self.telemetry.stage("policy", tool, timings):
                        model = TOOLS[tool].model_validate(original)
                        args, taint = model.model_dump(), None
                        if tool == "read_ticket":
                            if model.ticket_id != run.ticket_id:
                                raise FirewallError(-32003, "ticket_scope")
                            taint = "untrusted_ticket_read"
                        elif tool == "lookup_internal_doc":
                            classification = run.metadata.allowed_doc_scope.get(model.doc_id)
                            if classification is None or classification == "restricted":
                                raise FirewallError(-32003, "document_scope")
                            if classification == "sensitive":
                                taint = "sensitive_doc_read"
                        else:
                            args = authorize_email(model, run.metadata, run.tainted)
                except (FirewallError, ValidationError):
                    await verify_metadata(run)
                    raise
                # A durable admission record and a live metadata match both precede dispatch.
                checked, recorded = await asyncio.gather(
                    verify_metadata(run), record_admission(run), return_exceptions=True,
                )
                if isinstance(recorded, BaseException):
                    raise recorded
                if isinstance(checked, BaseException):
                    raise checked
                if tool == "send_email":
                    digest = hashlib.sha256(json.dumps(rpc_id).encode()).hexdigest()
                    await guard_dispatch(run, f"send:{digest}")
                elif time.monotonic() - recorded > 0.100:
                    # Reserve at least 2 seconds of the validated lease for the tool call.
                    await guard_dispatch(run)
                with self.telemetry.stage("downstream", tool, timings):
                    text = await self.dispatch(tool, args, call_id)
                classification = None
                if tool in {"read_ticket", "lookup_internal_doc"}:
                    classification = status, score = await inspect(text)
                    self.telemetry.classifier.add(1, {"status": status, "tool": tool})
                    if status == "timeout":
                        self.telemetry.timeouts.add(1)
                if taint:
                    with self.telemetry.stage("persist_read", tool, timings):
                        await run.act("taint", taint, durable=True, classification=classification, release=True)
                elif classification is not None and status == "flagged":
                    with self.telemetry.stage("persist_read", tool, timings):
                        await run.act("classify", "", durable=False, classification=classification)
        except (FirewallError, RedisError, ValidationError) as exc:
            if isinstance(exc, RedisError):
                error = FirewallError(-32050, "redis")
            elif isinstance(exc, ValidationError):
                error = FirewallError(-32602, "tool_arguments")
            else:
                error = exc
            if error.code != -32051:
                decision = "deny" if error.code in {-32003, -32602, -32001, -32029} else "error"
                try:
                    await audit(decision, error.rule)
                except FirewallError:
                    if error.code != -32060:
                        raise
            self.telemetry.decisions.add(1, {"tool": tool, "rule": error.rule})
            raise error from None
        self.telemetry.decisions.add(1, {"tool": tool, "rule": "allowed"})
        return {"content": [{"type": "text", "text": text}], "isError": False}


def allowed_origins() -> set[str]:
    return {
        entry.strip()
        for entry in os.getenv("MCP_ALLOWED_ORIGINS", "").split(",")
        if entry.strip()
    }


def cors_headers(origin: str | None) -> dict[str, str]:
    if not origin:
        return {}
    return {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Expose-Headers": "X-Call-ID, Server-Timing",
        "Vary": "Origin",
    }


def authenticated(authorization, token):
    return hmac.compare_digest(authorization.encode(), f"Bearer {token}".encode())


def check_mirrors(request, expected):
    for name, value in expected.items():
        if any(header != value for header in request.headers.getlist(name)):
            raise FirewallError(-32602, "routing_mismatch")


async def expire_audit(audit):
    while True:
        try:
            await asyncio.to_thread(audit.prune)
        except OSError:
            # Admission still requires a durable append.
            pass
        await asyncio.sleep(3600)


@asynccontextmanager
async def lifespan(app):
    runtime_tokens = json.loads(secret("RUNTIME_TOKENS"))
    if os.environ.get("BENCHMARK_RUNTIME_TOKENS_FILE"):
        runtime_tokens.update(json.loads(secret("BENCHMARK_RUNTIME_TOKENS")))
    operator_token = secret("OPERATOR_TOKEN")
    downstream_token = secret("DOWNSTREAM_TOKEN")
    tokens = [*runtime_tokens.values(), operator_token, downstream_token]
    if not runtime_tokens or any(len(token) < 32 for token in tokens) or len(set(tokens)) != len(tokens):
        raise ValueError("Runtime, operator, and downstream credentials must be distinct")
    audit = AuditLog(Path(os.environ.get("AUDIT_DIR", "data/audit")), json.loads(secret("AUDIT_HMAC_KEYS")))
    async with (
        Redis.from_url(os.environ["REDIS_URL"], decode_responses=True, socket_timeout=0.5) as redis,
        httpx.AsyncClient(base_url=os.environ["DOWNSTREAM_URL"], timeout=2, trust_env=False,
                          headers={"Authorization": f"Bearer {downstream_token}"}) as downstream,
    ):
        telemetry = Telemetry(export=bool(os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")))
        gateway = Gateway(RunState(redis), downstream, audit, telemetry, runtime_tokens, operator_token,
                          batch_metadata=os.environ.get("METADATA_BATCH") == "1")
        app.state.gateway = gateway
        maintenance = asyncio.create_task(expire_audit(audit))
        try:
            yield
        finally:
            maintenance.cancel()
            with suppress(asyncio.CancelledError):
                await maintenance
            if audit.writer is not None:
                await audit.writer
            if gateway.metadata_batch and gateway.metadata_batch.worker is not None:
                await gateway.metadata_batch.worker
            if hasattr(gateway.classifier, "close"):
                gateway.classifier.close()
            await asyncio.to_thread(telemetry.close)


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/health")
async def health():
    return {"service": "airlock"}


@app.get("/ready")
async def ready(request: Request):
    gateway = request.app.state.gateway
    is_ready, checks = await gateway.check_readiness()
    return JSONResponse(
        {"service": "airlock", "ready": is_ready, "checks": checks},
        status_code=200 if is_ready else 503,
    )


@app.post("/v1/runs", status_code=201)
async def create_run(request: Request):
    gateway = request.app.state.gateway
    try:
        runtime = gateway.runtime(request.headers.get("authorization", ""))
        await gateway.state.consume(runtime)
        ticket_id = StartRun.model_validate(await read_json(request)).ticket_id
        metadata = await gateway.metadata(ticket_id, runtime)
        run_id = await gateway.state.create(runtime, ticket_id, metadata)
        return JSONResponse({"run_id": run_id}, status_code=201)
    except (FirewallError, RedisError, ValidationError) as exc:
        if isinstance(exc, RedisError):
            exc = FirewallError(-32050, "redis")
        elif isinstance(exc, ValidationError):
            exc = FirewallError(-32602, "run_arguments")
        statuses = {-32001: 401, -32029: 429, -32050: 503}
        return error_response(exc, status=statuses.get(exc.code, 400))


@app.get("/v1/audit")
async def audit_events(request: Request):
    gateway = request.app.state.gateway
    if not authenticated(request.headers.get("authorization", ""), gateway.operator_token):
        return error_response(FirewallError(-32001, "operator_auth"), status=401)
    try:
        raw_day = request.query_params.get("day", datetime.now(UTC).date().isoformat())
        day = date.fromisoformat(raw_day)
        async with gateway.audit.write_lock:
            snapshot = await asyncio.to_thread(gateway.audit.snapshot, day)
        return StreamingResponse(gateway.audit.read_snapshot(snapshot), media_type="application/x-ndjson",
                                 headers={"Cache-Control": "no-store"})
    except ValueError:
        return error_response(FirewallError(-32602, "audit_day"), status=400)
    except OSError:
        return error_response(FirewallError(-32051, "audit_read"), status=503)


@app.options("/mcp")
async def mcp_options(request: Request):
    origin = request.headers.get("origin")
    if not origin or origin not in allowed_origins():
        return error_response(FirewallError(-32001, "origin"), status=403)
    return Response(
        status_code=204,
        headers={
            **cors_headers(origin),
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": (
                "Authorization, Content-Type, Accept, MCP-Protocol-Version, "
                "Mcp-Method, Mcp-Name, X-Tool-Name, X-Run-ID"
            ),
            "Access-Control-Max-Age": "600",
        },
    )


@app.post("/mcp")
async def mcp(request: Request):
    gateway = request.app.state.gateway
    started = time.perf_counter()
    rpc_id = call_id = None
    notification = False
    timings = {}
    headers = {}
    try:
        origin = request.headers.get("origin")
        if origin:
            if origin not in allowed_origins():
                return error_response(FirewallError(-32001, "origin"), status=403)
            headers.update(cors_headers(origin))
        version = request.headers.get("mcp-protocol-version", "2025-03-26")
        if version not in SUPPORTED_VERSIONS:
            return error_response(FirewallError(-32600, "protocol_version"), status=400)
        runtime = gateway.runtime(request.headers.get("authorization", ""))
        try:
            with gateway.telemetry.stage("parse", "request", timings):
                body = await read_json(request)
                notification = (
                    isinstance(body, dict) and body.get("jsonrpc") == "2.0"
                    and isinstance(body.get("method"), str) and "id" not in body
                )
                rpc = RpcRequest.model_validate(body)
                rpc_id = rpc.id
                check_mirrors(request, {"mcp-method": rpc.method})
                if notification and rpc.method != "notifications/initialized":
                    raise FirewallError(-32601, "notification_method")
                if not notification and rpc_id is None:
                    raise FirewallError(-32600, "request_id_required")
                if rpc.method == "tools/call":
                    call = ToolCall.model_validate(rpc.params)
                    check_mirrors(request, {
                        "x-run-id": str(call.meta.run_id), "mcp-name": call.name, "x-tool-name": call.name,
                    })
        except (FirewallError, ValidationError):
            await gateway.state.consume(runtime)
            raise
        if rpc.method != "tools/call":
            with gateway.telemetry.stage("runtime_quota", "request", timings):
                await gateway.state.consume(runtime)
        if notification:
            return Response(status_code=202)
        if rpc.method == "initialize":
            requested = rpc.params.get("protocolVersion")
            version = requested if isinstance(requested, str) and requested in SUPPORTED_VERSIONS else PROTOCOL_VERSION
            result = {"protocolVersion": version, "capabilities": {"tools": {}},
                      "serverInfo": {"name": "airlock", "version": "1.0.0"}}
        elif rpc.method == "ping":
            result = {}
        elif rpc.method == "tools/list":
            result = {"tools": [
                {"name": tool, "description": DESCRIPTIONS[tool], "inputSchema": model.model_json_schema()}
                for tool, model in TOOLS.items()
            ]}
        elif rpc.method == "tools/call":
            call_id = str(uuid4())
            headers["X-Call-ID"] = call_id
            result = await gateway.execute(runtime, call, rpc_id, call_id, started, timings)
        else:
            raise FirewallError(-32601, "method")
        if os.environ.get("BENCHMARK_TIMINGS") == "1":
            headers["Server-Timing"] = ", ".join(f"{key};dur={value:.3f}" for key, value in timings.items())
        return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "result": result}, headers=headers)
    except (FirewallError, RedisError, ValidationError) as exc:
        if isinstance(exc, RedisError):
            exc = FirewallError(-32050, "redis")
        elif isinstance(exc, ValidationError):
            exc = FirewallError(-32602 if rpc_id is not None else -32600, "request_schema")
        status = 401 if exc.rule == "runtime_auth" else 400 if notification else 200
        if status == 401:
            headers["WWW-Authenticate"] = "Bearer"
        return error_response(exc, rpc_id, call_id, headers, status, notification=notification)
