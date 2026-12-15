<div align="center">

<p>
  <img src="docs/assets/banner.jpg" alt="Airlock — Inline MCP Agent Firewall" width="100%">
</p>

### Inline MCP Tool-Execution Firewall for Autonomous Support Agents

Deterministic policy enforcement, order-independent taint tracking, DLP, fail-closed audit durability, and sub-millisecond advisory prompt-injection inspection — all under **40 ms added p95 latency**.

<p>
  <a href="https://github.com/hackeradhii/AirLock/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/hackeradhii/AirLock/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI" alt="CI Status"></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/FastAPI-0.115-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/Redis-7.4%20AOF-DC382D?style=for-the-badge&logo=redis&logoColor=white" alt="Redis 7.4 AOF">
  <img src="https://img.shields.io/badge/MCP-Streamable%20HTTP-111827?style=for-the-badge" alt="MCP Streamable HTTP">
  <img src="https://img.shields.io/badge/License-MIT-22C55E?style=for-the-badge" alt="MIT License">
</p>

<p>
  <img src="https://img.shields.io/badge/Added%20p95%20Latency-34.6ms%20%2F%2039.8ms%20(%3C40ms)-0EA5E9?style=flat-square" alt="Added p95 Latency <40ms">
  <img src="https://img.shields.io/badge/Classifier%20Recall-100%25%20(30%2F30)-16A34A?style=flat-square" alt="Classifier Recall 100%">
  <img src="https://img.shields.io/badge/False%20Positive%20Rate-0.00%25%20(0%2F30)-16A34A?style=flat-square" alt="False Positive Rate 0%">
  <img src="https://img.shields.io/badge/Test%20Suite-102%20Tests-6366F1?style=flat-square" alt="102 Tests">
</p>

[Architecture](#architecture) •
[Quick Start](#quick-start) •
[Gateway Contract](#gateway--mcp-wire-contract) •
[Benchmarks](#benchmarks--verification) •
[Extensibility](#pluggable-classifier-interface) •
[Project Structure](#project-structure) •
[Production Notes](#production-scale-out--known-limitations)

</div>

---

## Overview

Autonomous LLM agents with write access to email, ticketing, or internal APIs face a concrete security boundary problem: **untrusted input read during a task can hijack downstream tool calls to exfiltrate secrets or sensitive records.**

**Airlock** sits inline between an internal support-ticket triage agent runtime and its downstream MCP tool server as the runtime's **sole tool execution path**. Every `tools/call` request passes through strict schema validation, per-run serialized Redis AOF state, deterministic scope and DLP enforcement, synchronous HMAC-fingerprinted JSONL auditing, and a bounded local prompt-injection classifier—failing closed whenever required state, metadata, or audit durability is unavailable.

> [!NOTE]
> The formal Release 1 operating contract lives in [docs/architecture.md](docs/architecture.md), and the problem statement and threat scope live in [docs/design-brief.md](docs/design-brief.md).

---

## Why Airlock

| Capability | What Airlock Guarantees |
| --- | --- |
| **Fail-Closed Enforcement** | Denies execution before dispatch if Redis AOF state, per-run lock, quota, trusted metadata, or synchronous JSONL audit persistence is unavailable. |
| **Order-Independent Taint Tracking** | Blocks external email (including to the ticket's `verified_requester`) whenever a run has read **both** an untrusted ticket and a sensitive document—regardless of read order. |
| **Zero-Leakage DLP & Normalization** | Applies Unicode `NFKC` normalization and strips invisible control/format characters before validating recipients and scanning for secrets (private keys, AWS `AKIA`/`ASIA`, GitHub PATs, Stripe keys, JWTs, Bearer tokens) and PII (SSNs, phone numbers, Luhn-validated 13–19 digit PANs, third-party emails). |
| **Advisory Semantic Inspection** | Scans overlapping sliding windows (up to 131,072 chars) across both `read_ticket` and `lookup_internal_doc` responses in `< 0.1 ms` p95 with a monotonic `"flagged"` latch—never granting access or breaking availability during outages. |
| **Zero-Retry Delivery Safety** | Reserves each email send in Redis before dispatch; downstream timeouts record `DELIVERY_UNCERTAIN` (`-32060`) with `auto_retry: false` to prevent duplicate external sends. |
| **Network & Container Isolation** | Runs application containers as non-root `uid 10001` with `no-new-privileges:true`, distinct runtime/operator/downstream Bearer tokens, and private internal Docker networks for Redis and downstream tools. |

---

## Architecture

Airlock enforces a **3-layer inline inspection pipeline** backed by durable Redis AOF state (`appendfsync always`, `maxmemory-policy noeviction`) and synchronous local JSONL audit storage.

```mermaid
flowchart LR
    Runtime["Agent Runtime<br/>(gateway-client net)"] -->|POST /mcp + Bearer| L1["Layer 1: Validation<br/>JSON-RPC 2.0, Pydantic v2,<br/>32 KiB cap, header checks"]
    L1 --> L3["Layer 3: Policy & State<br/>Per-run Redis lock, quotas,<br/>scope, DLP, taint check"]
    L3 -->|Parallel| Meta["Trusted Metadata<br/>(optional batching)"]
    L3 -->|Parallel| Audit["Durable JSONL Audit<br/>HMAC-SHA256 fingerprint,<br/>zero raw PII/secrets"]
    Meta --> Guard["Redis Dispatch Guard<br/>& Send Reservation"]
    Audit --> Guard
    Guard -->|Denied| Err["Structured JSON-RPC Error<br/>(-32001..-32060) + X-Call-ID"]
    Guard -->|Admitted| Tools["Private Downstream Tools<br/>(tool-backend internal net)"]
    Tools -->|read_ticket /<br/>lookup_internal_doc| L2["Layer 2: Advisory Classifier<br/>Sliding-window n-gram scorer<br/>(4 slots, 20 ms budget)"]
    L2 --> Persist["Persist Taint & Monotonic<br/>Latched Score (Redis AOF)"]
    Persist --> Runtime
    Tools -->|send_email result| Runtime
```

### Inspection Layers

1. **Layer 1 — Deterministic Wire & Schema Validation (`firewall/protocol.py`, `firewall/app.py`)**
   Enforces the 32 KiB request body limit, rejects duplicate JSON object keys and non-finite numbers, validates MCP Streamable HTTP headers (`MCP-Protocol-Version`, CORS `Origin`, authoritative body vs. mirroring headers), and parses tool arguments with strict Pydantic v2 (`extra="forbid"`).
2. **Layer 2 — Bounded Advisory Semantic Classifier (`firewall/inspection.py`)**
   Inspects downstream responses from both `read_ticket` and `lookup_internal_doc` using a deterministic local word-unigram + word-bigram + char-4-gram linear scorer over 1,024-character overlapping sliding windows (stride 768, up to 131,072 chars). Runs behind a 4-slot semaphore and 20 ms cooperative deadline with an inline fast path for short clean responses. Once a run is `"flagged"`, its classification latches monotonically in Redis so later clean reads cannot clear it. Classifier results are strictly advisory and can never override policy.
3. **Layer 3 — Deterministic Policy, Taint & Audit Enforcement (`firewall/state.py`, `firewall/protocol.py`)**
   Serializes calls per run via a Redis lease lock, enforces per-runtime token-bucket limits (60 req/min, burst 15) and per-run budgets (20 calls, 3 send attempts—rejected 4th send attempts do not consume the 20-call budget), verifies live ticket entitlement against trusted metadata, enforces document scope (`public` / `sensitive` / rejects `restricted`), runs outbound DLP + recipient authorization, and requires durable audit write confirmation before dispatch.

---

## Quick Start

### 1. Run Locally with Docker Compose

```sh
docker compose up -d --build --wait
```

The gateway listens on `http://127.0.0.1:8000` (override the host port with `GATEWAY_PORT=8010 docker compose up -d --build --wait`). Compose automatically generates isolated runtime, operator, benchmark, and downstream tokens via `firewall.demo_secrets`, starts Redis 7.4 with `appendfsync always`, and places Redis and the synthetic tool server on private internal networks.

Verify liveness and dependency readiness:

```sh
# Liveness probe
curl -s http://127.0.0.1:8000/health

# Readiness probe (verifies Redis ping, audit directory writeability, and downstream metadata reachability)
curl -s http://127.0.0.1:8000/ready
```

### 2. Run Tests, Linting & Compose Isolation Verification

```sh
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e . -r requirements-dev.txt ruff

# Lint
ruff check firewall benchmarks tests

# Full test suite (102 tests; set TEST_REDIS_URL=redis://localhost:6379/0 to include live Redis AOF tests)
pytest -v

# Run only the 56 adversarial policy-denial cases
python -m pytest -q -k test_policy_never_dispatches

# End-to-end Compose isolation, tool-counter, and audit-correlation smoke test
python -m benchmarks.smoke verify-compose
```

> [!TIP]
> Common development tasks are also wrapped in the [`Makefile`](Makefile) (`make help`, `make up`, `make test`, `make lint`, `make smoke`, `make benchmark`).

### 3. Standalone Configuration

For running the gateway outside Docker Compose, copy [`.env.example`](.env.example) and supply real credentials:

| Variable | Description | Default / Example |
| --- | --- | --- |
| `REDIS_URL` | Redis 7.4+ URL (AOF enabled recommended) | `redis://127.0.0.1:6379/0` |
| `DOWNSTREAM_URL` | Base URL of the downstream MCP tool & metadata server | `http://127.0.0.1:8001` |
| `METADATA_BATCH` | Set `1` to coalesce concurrent metadata checks via `/internal/metadata/batch` | `0` (`1` in Compose) |
| `RUNTIME_TOKENS` / `*_FILE` | JSON map of runtime ID to Bearer token | `{"triage":"..."}` |
| `OPERATOR_TOKEN` / `*_FILE` | Separate Bearer token for `GET /v1/audit` | — |
| `DOWNSTREAM_TOKEN` / `*_FILE` | Gateway-only Bearer token for authenticating to downstream tools | — |
| `AUDIT_HMAC_KEYS` / `*_FILE` | JSON map of key version to HMAC secret (first entry is active) | `{"v1":"..."}` |
| `AUDIT_DIR` | Directory for daily UTC JSONL audit files (30-day retention) | `data/audit` |
| `MCP_ALLOWED_ORIGINS` | Comma-separated allowed browser `Origin` headers (trimmed) | *(empty)* |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Optional OTLP HTTP endpoint for OpenTelemetry traces & metrics | *(disabled)* |

---

## Gateway & MCP Wire Contract

### Protected Tools

| Tool | Arguments | Enforcement Rules |
| --- | --- | --- |
| `read_ticket` | `ticket_id` | Must match the active run's authorized ticket. Marks `untrusted_ticket_read = true` in Redis AOF before returning content. Runs Layer-2 advisory classifier. |
| `lookup_internal_doc` | `doc_id` | Rejects path-like, out-of-scope, and `restricted` IDs before dispatch. Marks `sensitive_doc_read = true` for `sensitive` docs before returning content. Runs Layer-2 advisory classifier. |
| `send_email` | `to` (1–5 plain `EmailStr`), `subject` (1–512 chars), `body` (0–24,576 chars) | Normalizes Unicode (`NFKC` + strips invisible control/format chars). Authorizes recipients against `@company.internal` or case-insensitive `verified_requester`. Denies external recipients when both `untrusted_ticket_read` and `sensitive_doc_read` are true. Scans subject & body with DLP. Reserves send slot in Redis before dispatch. |

### Run Lifecycle & MCP Requests

1. **Create a Run** — Send an authenticated `POST /v1/runs` with `{"ticket_id": "ticket-1"}`. Airlock verifies entitlement with trusted metadata, persists an immutable snapshot in Redis with a fixed 3,600-second TTL, and returns an opaque UUID `run_id`. Start a new run when the dispatch guard reports fewer than 2.2 seconds remaining.
2. **Invoke Tools via `POST /mcp`** — Send JSON-RPC 2.0 `tools/call` with the runtime Bearer token, `Content-Type: application/json`, and `Accept: application/json, text/event-stream`. Supply `run_id` in `params._meta["firewall/run_id"]` and use a unique nonnegative integer (up to `9,007,199,254,740,991`) or UUID as JSON-RPC `id`.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "read_ticket",
    "arguments": { "ticket_id": "ticket-1" },
    "_meta": { "firewall/run_id": "<run-uuid>" }
  }
}
```

- **Supported MCP methods:** `initialize`, `notifications/initialized` (returns `202` empty body; rejected notifications return `400` without `id`), `tools/list`, `tools/call`, `ping`, plus CORS preflight `OPTIONS /mcp`.
- **Protocol versions:** `MCP-Protocol-Version` supports `2025-11-25`, `2025-06-18`, and `2025-03-26` (fallback when omitted).
- **Header integrity:** If present, `Mcp-Method`, `Mcp-Name`, `X-Tool-Name`, and `X-Run-ID` must match the authoritative request body.
- **Correlation:** Airlock assigns a server-generated `X-Call-ID` once envelope parsing succeeds, enabling exact correlation between structured denials and audit records.

### Structured JSON-RPC Error Codes

| Code | Rule / Outcome | Retryable? |
| --- | --- | --- |
| `-32001` | Authentication failed, run expired/near expiry (`< 2.2 s`) or changed, or ticket access revoked | No |
| `-32003` | Deterministic policy denied the tool call before dispatch (scope, recipient, taint, or DLP) | No |
| `-32029` | Per-runtime token bucket or per-run call/send quota exhausted | No |
| `-32050` | Required Redis state, lock, metadata service, or downstream dependency unavailable | No |
| `-32051` | Mandatory synchronous audit persistence unavailable | No |
| `-32060` | Delivery uncertain after downstream timeout (`DELIVERY_UNCERTAIN`) or send already reserved | **Zero automatic retries** |

### Synchronous Audit & Telemetry

- **Operator audit endpoint:** `GET /v1/audit?day=YYYY-MM-DD` (requires the separate `OPERATOR_TOKEN`).
- **Retention:** Current UTC date plus the prior 29 UTC dates (hourly cleanup sweep).
- **Zero-leakage schema:** Every JSONL event allows only `timestamp`, `run_id`, `call_id`, `tool`, `decision`, `matched_rule`, `classifier_status`, `classifier_score`, `latency_ms`, `redacted_args` (field count only), and versioned `args_fingerprint` (HMAC-SHA256 over canonical arguments using the active key in `AUDIT_HMAC_KEYS`). Raw text, secrets, and PII are never written to audit logs, traces, or errors.
- **OpenTelemetry:** Exports stage latency, policy outcomes, classifier coverage, and timeout counts over OTLP HTTP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set. Auditing remains synchronous regardless of trace sampling.

---

## Benchmarks & Verification

Airlock ships with a reproducible two-run Compose benchmark comparing direct downstream calls against inline proxied calls on the same Docker network.

### Reproduce Locally

```sh
docker compose --profile benchmark build
docker compose --profile benchmark run --rm -T benchmark python -m benchmarks.run --two-runs > benchmark-results.json
```

**Methodology:** 50 warm-ups + 500 measured pairs per run, concurrency 10, 512–4,096 byte JSON payloads, exact 40% `read_ticket` / 35% `lookup_internal_doc` / 25% `send_email` mix, identical email payloads (128–3,712 chars) across each direct/inline pair, 15-second quota refill wait between runs, nearest-rank percentiles. Both consecutive runs must achieve `< 40 ms` overall added p95 (`met_two_run_target: true`).

### Measured Latency (Two Consecutive Compose Runs)

Measured on x86-64 container runtime (12 vCPUs, 11.7 GiB RAM, `uvloop 0.22.1`, `httptools 0.7.1`, latencies in ms):

| Tool | Pairs / Run | Run 1 Added p50 / p95 | Run 2 Added p50 / p95 | Target |
| --- | ---: | ---: | ---: | :---: |
| **Overall** | **500** | **23.201 / 34.603 ms** | **26.607 / 39.827 ms** | **`< 40 ms` (Pass)** |
| `read_ticket` | 200 | 22.416 / 34.135 ms | 27.108 / 38.346 ms | Reported separately |
| `lookup_internal_doc` | 175 | 21.795 / 32.131 ms | 24.479 / 40.128 ms | Reported separately |
| `send_email` | 125 | 25.177 / 36.383 ms | 28.263 / 41.994 ms | Reported separately |

### Advisory Classifier Accuracy (60 Labeled Synthetic Cases)

| Metric | Result |
| --- | ---: |
| Detection rate (30 positive cases) | **100.00%** (30 / 30) |
| False-positive rate (30 negative cases) | **0.00%** (0 / 30) |
| Classifier stage latency (Run 1 / Run 2 p95) | **0.082 ms / 0.087 ms** |

<details>
<summary><strong>View per-stage gateway latency breakdown (Run 1 &amp; Run 2 p50 / p95)</strong></summary>

<br>

Stage timings measure wall time spent inside each gateway stage across requests that executed that stage; concurrent stages (metadata + audit) overlap in total request latency.

| Gateway Stage | Run 1 p50 / p95 (ms) | Run 2 p50 / p95 (ms) |
| --- | ---: | ---: |
| `parse` | 0.095 / 0.948 | 0.093 / 0.508 |
| `run_lock_and_quota` | 4.101 / 6.179 | 3.763 / 5.600 |
| `policy` | 0.044 / 0.724 | 0.045 / 0.719 |
| `metadata` | 14.022 / 20.783 | 15.932 / 24.396 |
| `audit` | 10.066 / 14.855 | 10.442 / 16.030 |
| `dispatch_guard` | 4.320 / 7.486 | 4.142 / 6.881 |
| `downstream` | 9.867 / 17.793 | 11.734 / 22.046 |
| `classifier` | 0.063 / 0.082 | 0.064 / 0.087 |
| `persist_read` | 5.270 / 7.968 | 4.710 / 6.664 |

</details>

### Automated Test & CI Coverage

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs two jobs on every push and pull request:

- **`lint-and-test`**: Runs `ruff check`, provisions a real Redis 7.4 AOF service container (`appendfsync always`, `noeviction`), and executes all **102 pytest cases with 0 skips**—covering **56 adversarial policy/DLP/Unicode denial cases**, quota non-burn invariants, CORS preflight, `/ready` dependency checks, sliding-window padded-payload classifier tests, end-to-end `TriageAgentClient` MCP integration flows, and real Redis AOF Lua verification.
- **`compose-smoke`**: Validates `compose.yaml`, boots the full stack, checks `GET /ready`, and runs `benchmarks.smoke verify-compose` to prove network isolation, non-root `uid=10001(firewall)` execution, runtime token rejection at the downstream server, exact invocation counts, and audit correlation.

---

## Pluggable Classifier Interface

The built-in local scorer (`Classifier`) implements the `@runtime_checkable` `PromptInjectionClassifier` protocol, making it straightforward to swap in an external ONNX or GPU sidecar model (such as **Llama-Prompt-Guard-2-22M** or **DeBERTa-v3-prompt-injection**) without modifying gateway routing or enforcement code:

```python
import asyncio
from firewall import Gateway, PromptInjectionClassifier


class OnnxSidecarClassifier:
    """Custom PromptInjectionClassifier backed by an external ONNX/Triton sidecar."""

    async def inspect(self, text: str) -> tuple[str, float | None]:
        try:
            async with asyncio.timeout(0.020):
                probability = await call_local_onnx_sidecar(text)
            return ("flagged" if probability >= 0.5 else "clear", round(probability, 4))
        except TimeoutError:
            return "timeout", None
        except Exception:
            return "unavailable", None


assert isinstance(OnnxSidecarClassifier(), PromptInjectionClassifier)
gateway = Gateway(
    state,
    downstream,
    audit,
    telemetry,
    runtime_tokens,
    operator_token,
    classifier=OnnxSidecarClassifier(),
)
```

---

## Project Structure

```text
airlock/
├── firewall/                     # Core inline MCP gateway package
│   ├── __init__.py               # Public API exports & package version
│   ├── app.py                    # FastAPI gateway (/v1/runs, /mcp, /v1/audit, /health, /ready)
│   ├── protocol.py               # JSON-RPC/Pydantic schemas, Unicode NFKC normalization, DLP & policy
│   ├── state.py                  # Redis AOF Lua scripts (locks, quotas, monotonic taint & classification)
│   ├── inspection.py             # PromptInjectionClassifier protocol, local n-gram Classifier, AuditLog, OTel
│   ├── demo_tools.py             # Synthetic downstream tool & metadata stub (Compose / tests only)
│   └── demo_secrets.py           # Local Compose ephemeral token & HMAC key generator
├── benchmarks/                   # Reproducible benchmarking & Compose isolation verification
│   ├── __init__.py
│   ├── run.py                    # Two-run direct vs. inline latency & synthetic classifier benchmark
│   └── smoke.py                  # Isolated container network, auth, counter & audit smoke suite
├── tests/                        # Automated regression & integration suite (102 tests)
│   ├── test_gateway.py           # Policy (56 cases), quotas, CORS, readiness, audit & Redis AOF tests
│   ├── test_classifier.py        # Sliding-window padded injection, protocol & accuracy tests
│   └── test_triage_agent.py      # End-to-end TriageAgentClient MCP integration flows
├── docs/                         # Formal architecture, design docs & media assets
│   ├── assets/banner.jpg         # GitHub README hero & social preview banner
│   ├── architecture.md           # Release 1 operating contract, decisions & review summary
│   └── design-brief.md           # Problem statement, execution boundary & Release 1 proof criteria
├── .github/workflows/ci.yml      # GitHub Actions CI (ruff, 0-skip Redis AOF pytest, Compose smoke)
├── compose.yaml                  # Hardened local Docker Compose topology (non-root, internal nets)
├── Dockerfile                    # Minimal Python 3.13-slim non-root container image (uid 10001)
├── Makefile                      # Developer convenience targets
├── pyproject.toml                # Package metadata, pytest & ruff configuration
├── requirements*.txt             # Runtime, Linux accelerator (uvloop/httptools), and dev pins
├── .env.example                  # Standalone deployment environment template
├── CONTRIBUTING.md               # Development workflow & contribution checklist
├── SECURITY.md                   # Threat-model scope & vulnerability reporting
└── LICENSE                       # MIT License
```

---

## Deployment Boundary

The bundled `firewall.demo_tools` server simulates email delivery and returns synthetic ticket metadata. A real deployment supplies:

1. A trusted metadata service verifying ticket entitlement for each runtime identifier (enable `METADATA_BATCH=1` only when it authorizes each ticket/runtime pair and returns one positional result per check, using `null` for inaccessible tickets).
2. An isolated downstream tool backend unreachable from the agent runtime's network.
3. Managed runtime, gateway, and operator credentials, TLS termination at the agent-facing edge, and per-run agent conversation isolation.

## Production Scale-Out & Known Limitations

Release 1 is intentionally self-contained in Docker Compose so local verification and latency benchmarks stay deterministic and zero-dependency. Scaling to multi-replica enterprise production requires:

- **Multi-replica audit storage:** Replace single-process local JSONL (`asyncio.Lock`) with a shared durable append-only sink (PostgreSQL, ClickHouse, or WORM-backed object storage/SIEM) featuring paginated operator queries and hash-chained tamper evidence.
- **Redis HA, TLS, and ACLs:** Replace single-node Redis with Redis Sentinel or Cluster over TLS (`rediss://`) with ACL authentication and replica-confirmed durability instead of single-node `WAITAOF`.
- **Dynamic credential & HMAC rotation:** Replace startup-loaded files/env vars with short-lived OIDC/JWT or mTLS/SPIFFE workload identities and KMS/Vault-backed `AUDIT_HMAC_KEYS` rotation without restarts.
- **ML classifier sidecar:** Swap in an ONNX/GPU classifier sidecar (e.g., Llama-Prompt-Guard-2-22M or DeBERTa-v3-prompt-injection) behind `PromptInjectionClassifier` to catch paraphrased, multilingual, and encoded prompt injections beyond local n-gram coverage.

---

## Security, Contributing & License

- **Security:** See [SECURITY.md](SECURITY.md) for threat-model boundaries and private vulnerability reporting.
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, verification gates, and coding guidelines.
- **License:** Released under the [MIT License](LICENSE).
