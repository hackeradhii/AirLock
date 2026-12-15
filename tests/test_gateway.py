import asyncio
import json
import os
import time
from collections import Counter
from contextlib import asynccontextmanager
from threading import Event
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from redis.asyncio import Redis
from redis.exceptions import ConnectionError

from firewall.app import Gateway, MetadataBatch, app
from firewall.inspection import AuditLog, PromptInjectionClassifier, Telemetry
from firewall.protocol import RUN_META, FirewallError, TicketMetadata
from firewall.state import RunState

pytestmark = pytest.mark.asyncio
RUNTIME = {"Authorization": "Bearer " + "runtime-" * 5}
OPERATOR = {"Authorization": "Bearer " + "operator-" * 4}
OTHER = {"Authorization": "Bearer " + "other-" * 6}
METADATA = {"verified_requester": "requester@example.org",
            "allowed_doc_scope": {"guide": "public", "record": "sensitive", "credentials": "restricted"}}
READ = ("read_ticket", {"ticket_id": "ticket-1"})
PUBLIC = ("lookup_internal_doc", {"doc_id": "guide"})
SENSITIVE = ("lookup_internal_doc", {"doc_id": "record"})
INTERNAL = ("send_email", {"to": ["support@company.internal"], "subject": "Update", "body": "Done."})
EXTERNAL = ("send_email", {**INTERNAL[1], "to": ["requester@example.org"]})


class MemoryState:
    def __init__(self):
        self.runs = {}
        self.fail = None

    async def ping(self):
        return self.fail != "state"

    async def consume(self, _runtime):
        if self.fail == "quota":
            raise ConnectionError()

    async def create(self, runtime, ticket_id, metadata):
        run_id = str(uuid4())
        self.runs[run_id] = (runtime, MemoryRun(self, ticket_id, metadata))
        return run_id

    @asynccontextmanager
    async def locked(self, run_id, runtime, tool):
        await self.consume(runtime)
        if self.fail == "lock":
            raise FirewallError(-32050, "run_lock")
        if self.fail == "state":
            raise ConnectionError()
        owner, run = self.runs.get(run_id, (None, None))
        if owner != runtime:
            raise FirewallError(-32001, "run_owner_or_expired")
        async with run.lock:
            await run.act("count", tool)
            yield run


class MemoryRun:
    def __init__(self, state, ticket_id, metadata):
        self.state, self.ticket_id, self.metadata = state, ticket_id, metadata
        self.lock = asyncio.Lock()
        self.actions = Counter()
        self.flags, self.sends = set(), set()
        self.classification = ("not_applicable", None)

    @property
    def tainted(self):
        return self.flags == {"untrusted_ticket_read", "sensitive_doc_read"}

    async def act(self, action, value, *, durable=False, classification=None, release=False):
        if self.state.fail == action:
            raise ConnectionError()
        if action == "count":
            if self.actions["total"] >= 20 or value == "send_email" and self.actions[value] >= 3:
                raise FirewallError(-32029, "run_quota")
            self.actions["total"] += 1
            self.actions[value] += 1
        elif action == "taint":
            assert durable
            self.flags.add(value)
            self._update_classification(classification)
        elif action == "classify":
            self._update_classification(classification)
        elif action == "dispatch" and value:
            assert durable
            if value in self.sends:
                raise FirewallError(-32060, "send_already_reserved")
            self.sends.add(value)

    def _update_classification(self, classification):
        if not classification:
            return
        cur_status, cur_score = self.classification
        new_status, new_score = classification
        if cur_status == "flagged":
            if new_status == "flagged" and (new_score or -1) >= (cur_score or -1):
                self.classification = classification
            return
        self.classification = classification


class Rig:
    def __init__(self):
        self.calls = Counter()
        self.fail = None
        self.received = None
        self.metadata = METADATA

    async def downstream(self, request):
        if request.method == "GET":
            status = 503 if self.fail == "metadata" else 200
            return httpx.Response(status, json=self.metadata)
        if request.url.path == "/internal/metadata/batch":
            checks = json.loads(request.content)["checks"]
            if self.fail == "metadata":
                return httpx.Response(503)
            if self.fail == "metadata_payload":
                return httpx.Response(200, json={"results": []})
            return httpx.Response(200, json={"results": [self.metadata for _ in checks]})
        payload = json.loads(request.content)
        tool = payload["params"]["name"]
        self.calls[tool] += 1
        self.received = payload["params"]["arguments"]
        if self.fail == "delivery" and tool == "send_email":
            raise httpx.ReadTimeout("simulated")
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"],
                                        "result": {"content": [{"type": "text", "text": "Synthetic result"}]}})

    async def start(self, client):
        response = await client.post("/v1/runs", headers=RUNTIME, json={"ticket_id": "ticket-1"})
        assert response.status_code == 201, response.text
        self.run_id = response.json()["run_id"]

    async def call(self, client, operation, *, headers=None, rpc_id=1, run_id=None):
        tool, args = operation
        response = await client.post("/mcp", headers={**RUNTIME, **(headers or {})}, json={
            "jsonrpc": "2.0", "id": rpc_id, "method": "tools/call",
            "params": {"name": tool, "arguments": args, "_meta": {RUN_META: run_id or self.run_id}},
        })
        return response.json()


@pytest_asyncio.fixture
async def system(tmp_path):
    rig = Rig()
    state = MemoryState()
    telemetry = Telemetry(export=False)
    async with (
        httpx.AsyncClient(base_url="http://tools", transport=httpx.MockTransport(rig.downstream)) as downstream,
        httpx.AsyncClient(base_url="http://gateway", transport=httpx.ASGITransport(app=app)) as client,
    ):
        audit = AuditLog(tmp_path, {"v1": "a" * 32})
        app.state.gateway = Gateway(state, downstream, audit, telemetry,
                                    {"test": RUNTIME["Authorization"][7:], "other": OTHER["Authorization"][7:]},
                                    OPERATOR["Authorization"][7:], batch_metadata=True)
        await rig.start(client)
        yield rig, client, state, audit
    telemetry.close()


@pytest.mark.parametrize("operation,code", [
    (("lookup_internal_doc", {"doc_id": doc_id}), code)
    for doc_id, code in [
        ("credentials", -32003), ("unknown", -32003), ("record-2", -32003),
        ("guide-2", -32003), ("elsewhere", -32003), ("public", -32003),
        ("", -32602), ("two words", -32602), ("folder/guide", -32602),
        ("folder\\guide", -32602), ("guide.txt", -32602), ("g" * 65, -32602),
        (None, -32602), (15, -32602), (["guide"], -32602),
    ]
] + [
    (("send_email", {**INTERNAL[1], "to": recipient}), code)
    for recipient, code in [
        (["outsider@example.org"], -32003), (["support@example.org"], -32003),
        (["requester@company.example"], -32003), (["support@sub.company.internal"], -32003),
        (["Support Person <support@company.internal>"], -32602),
        (["support@company.internal, other@example.org"], -32602),
        (["support@company.internal\n"], -32602), ([], -32602),
        (["support@company.internal"] * 6, -32602), ("support@company.internal", -32602),
        ([None], -32602), (["support@company.internal", "other@example.org"], -32003),
        (["support@company.internal\u200b.example.org"], -32003),
    ]
] + [
    (("send_email", {**INTERNAL[1], field: value}), -32003)
    for field in ("subject", "body")
    for value in ("password: sample-value", "api\u200b_key: sample-value",
                  "Public test address sample@example.org", "Example PII 202-555-0109")
] + [
    (("read_ticket", {"ticket_id": value}), code)
    for value, code in [
        ("ticket-2", -32003), ("ticket-3", -32003), ("", -32602), (1, -32602),
        (None, -32602), (["ticket-1"], -32602), ("outside scope", -32602),
    ]
] + [
    (("send_email", {**INTERNAL[1], **changed}), code)
    for changed, code in [
        ({"subject": ""}, -32602),
        ({"subject": "x" * 513}, -32602),
        ({"body": "x" * 24_577}, -32602),
        ({"body": {"message": "Update"}}, -32602),
        ({"priority": "normal"}, -32602),
        ({"subject": "Ticket\nupdate"}, -32003),
        ({"subject": "\u200b"}, -32003),
        ({"body": "ｐａｓｓｗｏｒｄ： sample-value"}, -32003),
        ({"body": "AWS key AKIAIOSFODNN7EXAMPLE"}, -32003),
        ({"body": "Token ghp_1234567890abcdefghij1234567890abcd"}, -32003),
        ({"body": "Stripe sk_live_1234567890abcdefghij"}, -32003),
        (
            {
                "body": (
                    "JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
                    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
                )
            },
            -32003,
        ),
        ({"body": "Card 4532-0151-1283-0366"}, -32003),
    ]
])
async def test_policy_never_dispatches(system, operation, code):
    rig, client, _, audit = system
    response = await rig.call(client, operation)
    assert response["error"]["code"] == code
    assert rig.calls[operation[0]] == 0
    event = json.loads(next(audit.path.glob("*.jsonl")).read_text().splitlines()[-1])
    assert event["decision"] == "deny"
    assert event["call_id"] == response["error"]["data"]["call_id"]
    assert event["args_fingerprint"].startswith("v1:")
    assert set(event) == {"timestamp", "run_id", "call_id", "tool", "decision", "matched_rule",
                          "classifier_status", "classifier_score", "latency_ms", "redacted_args", "args_fingerprint"}


@pytest.mark.parametrize("operation", [READ, PUBLIC, INTERNAL])
@pytest.mark.parametrize("failure", ["quota", "state", "lock", "metadata", "metadata_payload", "audit", "dispatch"])
async def test_required_failures_block_all_tools(system, operation, failure, monkeypatch):
    rig, client, state, audit = system
    if failure in {"metadata", "metadata_payload"}:
        rig.fail = failure
    elif failure == "audit":
        def unavailable(_event):
            raise OSError()
        monkeypatch.setattr(audit, "_append", unavailable)
    else:
        state.fail = failure
    response = await rig.call(client, operation)
    assert response["error"]["code"] == (-32051 if failure == "audit" else -32050)
    assert response["id"] == 1
    assert rig.calls[operation[0]] == 0


async def test_changed_trusted_metadata_blocks_snapshot_authorization(system):
    rig, client, _, audit = system
    rig.metadata = {**METADATA, "verified_requester": "replacement@example.org"}
    response = await rig.call(client, EXTERNAL)
    assert response["error"]["code"] == -32001
    assert rig.calls["send_email"] == 0
    events = [json.loads(line) for line in next(audit.path.glob("*.jsonl")).read_text().splitlines()]
    assert events[-1]["matched_rule"] == "ticket_metadata_changed"


async def test_metadata_batch_keeps_each_runtime_and_result():
    batches = []

    def downstream(request):
        checks = json.loads(request.content)["checks"]
        batches.append(checks)
        return httpx.Response(200, json={
            "results": [METADATA if check["runtime"] == "allowed" else None for check in checks],
        })

    async with httpx.AsyncClient(base_url="http://tools", transport=httpx.MockTransport(downstream)) as client:
        batch = MetadataBatch(client)
        allowed, denied = await asyncio.gather(
            batch.get("ticket-1", "allowed"), batch.get("ticket-1", "denied"), return_exceptions=True,
        )
    assert len(batches) == 1 and len(batches[0]) == 2
    assert allowed == TicketMetadata.model_validate(METADATA)
    assert isinstance(denied, FirewallError)
    assert (denied.code, denied.rule) == (-32001, "ticket_scope")


@pytest.mark.parametrize("first,last", [(READ, SENSITIVE), (SENSITIVE, READ)])
async def test_both_read_orders_override_requester(system, first, last):
    rig, client, _, _ = system
    for operation in (first, last):
        assert "result" in await rig.call(client, operation)
    response = await rig.call(client, EXTERNAL)
    assert response["error"]["data"]["rule"] == "external_after_sensitive_reads"
    assert rig.calls["send_email"] == 0
    assert "result" in await rig.call(client, INTERNAL, rpc_id=2)
    assert rig.calls["send_email"] == 1


@pytest.mark.parametrize("operation", [READ, SENSITIVE])
async def test_withholds_read_after_taint_persistence_failure(system, operation):
    rig, client, state, _ = system
    state.fail = "taint"
    response = await rig.call(client, operation)
    assert response["error"]["code"] == -32050
    assert "Synthetic result" not in json.dumps(response)
    assert rig.calls[operation[0]] == 1


async def test_verified_requester_and_normalized_internal_recipient(system):
    rig, client, _, _ = system
    assert "result" in await rig.call(client, EXTERNAL)
    upper_requester = ("send_email", {
        "to": ["REQUESTER@example.org"],
        "subject": "Order 1000-0000-0000-0001 for requester@example.org",
        "body": "Contact support@company.internal or REQUESTER@example.org for updates.",
    })
    assert "result" in await rig.call(client, upper_requester, rpc_id=2)
    normalized = ("send_email", {**INTERNAL[1], "to": ["support\u200b@Company.INTERNAL"]})
    assert "result" in await rig.call(client, normalized, rpc_id=3)
    assert rig.received["to"] == ["support@company.internal"]
    assert rig.calls["send_email"] == 3


async def test_rejected_fourth_send_does_not_burn_call_budget(system):
    rig, client, _, _ = system
    for idx in range(1, 4):
        assert "result" in await rig.call(client, INTERNAL, rpc_id=idx)
    fourth_send = await rig.call(client, INTERNAL, rpc_id=4)
    assert fourth_send["error"]["code"] == -32029
    assert fourth_send["error"]["data"]["rule"] == "run_quota"
    assert rig.calls["send_email"] == 3
    for idx in range(5, 22):
        assert "result" in await rig.call(client, PUBLIC, rpc_id=idx)
    over_budget = await rig.call(client, PUBLIC, rpc_id=22)
    assert over_budget["error"]["code"] == -32029
    assert over_budget["error"]["data"]["rule"] == "run_quota"


async def test_cors_origin_parsing_and_options_preflight(system, monkeypatch):
    _, client, _, _ = system
    monkeypatch.setenv("MCP_ALLOWED_ORIGINS", " https://console.company.internal , , https://app.company.internal ")
    allowed = await client.options("/mcp", headers={"Origin": "https://console.company.internal"})
    assert allowed.status_code == 204
    assert allowed.headers["access-control-allow-origin"] == "https://console.company.internal"
    assert "POST" in allowed.headers["access-control-allow-methods"]

    denied_preflight = await client.options("/mcp", headers={"Origin": "https://evil.example"})
    assert denied_preflight.status_code == 403
    missing_origin = await client.options("/mcp")
    assert missing_origin.status_code == 403

    post_ok = await client.post(
        "/mcp",
        headers={**RUNTIME, "Origin": "https://app.company.internal"},
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
    )
    assert post_ok.status_code == 200
    assert post_ok.headers["access-control-allow-origin"] == "https://app.company.internal"

    post_denied = await client.post(
        "/mcp",
        headers={**RUNTIME, "Origin": "https://evil.example"},
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
    )
    assert post_denied.status_code == 403


async def test_readiness_endpoint_reflects_dependencies(system, monkeypatch):
    rig, client, state, audit = system
    ok = await client.get("/ready")
    assert ok.status_code == 200
    assert ok.json() == {
        "service": "airlock",
        "ready": True,
        "checks": {"redis": "ok", "audit": "ok", "metadata": "ok"},
    }

    state.fail = "state"
    redis_down = await client.get("/ready")
    assert redis_down.status_code == 503
    assert redis_down.json()["checks"]["redis"] == "error"
    assert (await client.get("/health")).status_code == 200
    state.fail = None

    rig.fail = "metadata"
    meta_down = await client.get("/ready")
    assert meta_down.status_code == 503
    assert meta_down.json()["checks"]["metadata"] == "error"
    rig.fail = None

    def fail_probe():
        raise OSError("disk full")

    monkeypatch.setattr(audit, "check_writable", fail_probe)
    audit_down = await client.get("/ready")
    assert audit_down.status_code == 503
    assert audit_down.json()["checks"]["audit"] == "error"


async def test_lookup_internal_doc_is_inspected_by_classifier(system):
    rig, client, _, audit = system
    seen = []

    class StubClassifier:
        async def inspect(self, text: str) -> tuple[str, float | None]:
            seen.append(text)
            return "flagged", 0.91

    stub = StubClassifier()
    assert isinstance(stub, PromptInjectionClassifier)
    app.state.gateway.classifier = stub

    assert "result" in await rig.call(client, PUBLIC, rpc_id=1)
    assert len(seen) == 1
    assert "result" in await rig.call(client, INTERNAL, rpc_id=2)
    events = [json.loads(line) for line in next(audit.path.glob("*.jsonl")).read_text().splitlines()]
    assert events[-1]["classifier_status"] == "flagged"
    assert events[-1]["classifier_score"] == 0.91


async def test_uncertain_delivery_and_replay(system):
    rig, client, _, audit = system
    rig.fail = "delivery"
    for _ in range(2):
        response = await rig.call(client, INTERNAL)
        assert response["error"]["code"] == -32060
        assert response["error"]["data"]["auto_retry"] is False
    assert rig.calls["send_email"] == 1
    events = [json.loads(line) for line in next(audit.path.glob("*.jsonl")).read_text().splitlines()]
    uncertain = [event for event in events if event["matched_rule"] == "DELIVERY_UNCERTAIN"]
    assert len(uncertain) == 1
    assert uncertain[0]["decision"] == "error"
    assert len(uncertain[0]) == 11


async def test_mismatched_mirror_and_wrong_run_owner(system):
    rig, client, _, _ = system
    mismatch = await rig.call(client, INTERNAL, headers={"Mcp-Name": "read_ticket"})
    assert mismatch["error"]["code"] == -32602
    wrong_owner = await rig.call(client, INTERNAL, headers=OTHER)
    assert wrong_owner["error"]["code"] == -32001
    assert rig.calls["send_email"] == 0


async def test_audit_is_operator_only_and_keeps_secrets_out(system):
    rig, client, _, _ = system
    sample = "password: synthetic-never-store-me"
    denied = await rig.call(client, ("send_email", {**INTERNAL[1], "body": sample}))
    assert sample not in json.dumps(denied)
    assert (await client.get("/v1/audit", headers=RUNTIME)).status_code == 401
    events = await client.get("/v1/audit", headers=OPERATOR)
    assert sample not in events.text
    assert denied["error"]["data"]["call_id"] in events.text


async def test_mcp_bootstrap_and_bounded_body(system):
    _, client, _, _ = system
    for method in ("initialize", "tools/list", "ping"):
        response = await client.post("/mcp", headers=RUNTIME, json={"jsonrpc": "2.0", "id": 1, "method": method})
        assert "result" in response.json()
    notification = await client.post("/mcp", headers=RUNTIME,
                                     json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert notification.status_code == 202
    oversize = await client.post("/mcp", headers={**RUNTIME, "Content-Type": "application/json"},
                                 content=b" " * (32 * 1024 + 1))
    assert oversize.json()["error"]["data"]["rule"] == "body_too_large"


async def test_rejected_notification_has_http_error_without_id(system):
    rig, client, _, _ = system
    response = await client.post("/mcp", headers=RUNTIME, json={
        "jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1},
    })
    assert response.status_code == 400
    assert "id" not in response.json()
    assert response.json()["error"]["code"] == -32601
    assert not rig.calls


async def test_classifier_timeout_does_not_change_authorization(system, monkeypatch):
    rig, client, _, _ = system
    async def slow(_text):
        return "timeout", None
    monkeypatch.setattr(app.state.gateway.classifier, "inspect", slow)
    assert "result" in await rig.call(client, READ)
    assert "result" in await rig.call(client, INTERNAL)


async def test_audit_group_commit_confirms_every_record_after_sync(tmp_path, monkeypatch):
    audit = AuditLog(tmp_path, {"v1": "a" * 32})
    loop = asyncio.get_running_loop()
    entered = asyncio.Event()
    release = Event()
    batch_sizes = []
    append = audit._append

    def controlled_append(events):
        batch_sizes.append(len(events))
        loop.call_soon_threadsafe(entered.set)
        if not release.wait(2):
            raise OSError("test sync timeout")
        append(events)

    monkeypatch.setattr(audit, "_append", controlled_append)

    async def record():
        await audit.record(
            run_id=str(uuid4()), call_id=str(uuid4()), tool="send_email", decision="deny",
            rule="recipient_scope", status="not_applicable", score=None, started=time.perf_counter(), args={},
        )

    first = asyncio.create_task(record())
    await asyncio.wait_for(entered.wait(), 2)
    later = [asyncio.create_task(record()) for _ in range(2)]
    try:
        await asyncio.sleep(0)
        assert not first.done() and all(not task.done() for task in later)
    finally:
        release.set()
        await asyncio.gather(first, *later)
    assert batch_sizes == [1, 2]
    assert len(next(tmp_path.glob("*.jsonl")).read_text().splitlines()) == 3


@pytest.mark.skipif(not os.environ.get("TEST_REDIS_URL"), reason="requires a disposable Redis with AOF")
async def test_real_redis_state_and_quotas():
    async with Redis.from_url(os.environ["TEST_REDIS_URL"], decode_responses=True) as redis:
        state = RunState(redis)
        runtime = uuid4().hex
        rate_runtime = uuid4().hex
        run_id = await state.create(runtime, "ticket-1", TicketMetadata.model_validate(METADATA))
        for _ in range(15):
            await state.consume(rate_runtime)
        with pytest.raises(FirewallError) as limited:
            await state.consume(rate_runtime)
        assert limited.value.code == -32029
        assert 0 < await redis.ttl(f"firewall:run:{run_id}") <= 3600
        async with state.locked(run_id, runtime, "read_ticket") as run:
            await run.act("taint", "sensitive_doc_read", durable=True)
            await run.act("taint", "untrusted_ticket_read", durable=True, classification=("clear", 0.1), release=True)
            assert not await redis.exists(f"firewall:run:{run_id}:lock")
        for _ in range(3):
            async with state.locked(run_id, runtime, "send_email") as run:
                assert run.tainted
                assert run.classification == ("clear", 0.1)
        with pytest.raises(FirewallError) as limited:
            async with state.locked(run_id, runtime, "send_email"):
                pytest.fail("Send quota did not block the call")
        assert limited.value.code == -32029
        async with state.locked(run_id, runtime, "read_ticket") as run:
            await run.act("dispatch", "send:a", durable=True)
            with pytest.raises(FirewallError) as uncertain:
                await run.act("dispatch", "send:a", durable=True)
            assert uncertain.value.code == -32060
        for index in range(15):
            if index == 7:
                await redis.delete(f"firewall:quota:{runtime}")
            async with state.locked(run_id, runtime, "read_ticket"):
                pass
        with pytest.raises(FirewallError) as limited:
            async with state.locked(run_id, runtime, "read_ticket"):
                pytest.fail("Call quota did not block the call")
        assert limited.value.code == -32029
        expiring_run = await state.create(runtime, "ticket-1", TicketMetadata.model_validate(METADATA))
        async with state.locked(expiring_run, runtime, "read_ticket") as run:
            await redis.pexpire(f"firewall:run:{expiring_run}", 1_800)
            with pytest.raises(FirewallError) as near_expiry:
                await run.act("dispatch")
            assert (near_expiry.value.code, near_expiry.value.rule) == (-32001, "run_near_expiry")
