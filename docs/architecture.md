# Airlock — Release 1 Architecture & Operating Contract

- **Author:** Adhii
- **Date:** 2026-10-07
- **Source:** [Airlock Design Brief](design-brief.md)
- **Status:** Final — Release 1 operating contract.

## Overview

Release 1 protects an internal support-ticket triage agent at the point where its tool calls can disclose data or send email. The runtime submits MCP-style JSON-RPC `tools/call` requests to an inline FastAPI gateway, its sole tool execution path. Operators can independently measure the synthetic tool server through a test-only benchmark profile. A completed policy denial records the matched rule for downstream counter verification. ([Execution boundary](design-brief.md#release-1-execution-boundary))

## Analysis

Order-independent taint state keeps external email policy consistent across the two possible read orders. Serializing calls within a run gives each decision a committed view of earlier reads, at the cost of contention within that run. Required checks favor preventing disclosure over tool availability. The bounded advisory classifier preserves deterministic enforcement during inference outages. Audit records retain correlation and rule evidence without retaining the text that triggered the decision.

## Goals vs. Non-Goals

**Agreed Release 1 goals**

- Route `read_ticket(ticket_id)`, `lookup_internal_doc(doc_id)`, and `send_email(to, subject, body)` through the gateway. Use strict Pydantic validation and enforce ticket and document scope before dispatching reads. Treat ticket content as untrusted and reject path-like, out-of-scope, and restricted document IDs. ([Execution boundary](design-brief.md#release-1-execution-boundary))
- Use a lightweight local classifier to flag possible prompt injection. Deterministic policy retains authorization authority. Apply rate limits, normalize and authorize each routing address, and scan the normalized subject and body for secrets and prohibited personal data. Deny external sends whenever both read flags are true. Either read can occur first, and the verified requester exception is subject to this rule. ([Inspection and policy](design-brief.md#inspection-and-policy))
- Return a structured JSON-RPC policy denial before dispatch. Record the call ID, ticket run, tool, redacted arguments, keyed fingerprint of the original arguments, matched rule, and decision latency. Keep raw secrets and personal data out of logs and errors. ([Inspection and policy](design-brief.md#inspection-and-policy))
- Prove one downstream invocation for an allowed email and zero for each denied email, with matching structured denials and audit events. Prove the runtime has no direct tool execution path and that out-of-scope and restricted document requests produce zero downstream document lookups. Include 50+ synthetic policy regression cases and allowed controls for ordinary triage and the verified requester exception. ([Release proof](design-brief.md#release-1-proof))
- Publish detection rate, false-positive rate, and added p95 latency with a target below 40 ms. Include a Mermaid diagram of the three inspection layers and one-command local setup using `docker compose up`. ([README proof](design-brief.md#must-have-readme-proof))

**Agreed Release 1 non-goals**

- OpenAI-compatible prompt proxying. The release exposes the three named tool operations through the chosen runtime interface. ([Execution boundary](design-brief.md#release-1-execution-boundary))

## Alternatives Weighed

The author selected an inline gateway, per-run serialization, and advisory classification.

| Alternative | Trade-off for Release 1 |
| --- | --- |
| Put all enforcement in the downstream tool server | This can remove a network hop if one server owns all three tools and can share authorization state. It would move the agreed credential boundary and require control of each protected operation in the downstream implementation. |
| Use only deterministic inspection | This would simplify latency and availability. It would omit the required semantic signal for untrusted ticket content and the planned detector benchmark. Keep deterministic policy as the decision authority with local classification included in Release 1. |
| Allow overlapping calls with atomic state-based authorization for each send | This can reduce contention within a busy run. It needs an ordering that remains valid through dispatch. Release 1 serializes calls within each run. |
| Require a classifier verdict before continuing | This makes a verdict a condition for completing a ticket read. It adds inference delay and makes a classifier outage a workflow outage. An advisory path with explicit coverage and timeout metrics preserves deterministic enforcement on the inputs it can verify. |

## Key Decisions & Operating Contract

1. **Run lifecycle.** Authenticated runtime Bearer token plus `ticket_id` at `POST /v1/runs` returns an opaque UUID `run_id`. Redis persists the owner, ticket, trusted `verified_requester`, `allowed_doc_scope`, and document classes `public | sensitive | restricted` with AOF and a fixed 3,600-second TTL. A per-run Redis lock has a 10-second lease and a 2-second acquire timeout. Distinct runs proceed concurrently. Persist `untrusted_ticket_read` and `sensitive_doc_read` before releasing the corresponding content.
2. **Wire contract.** MCP Streamable HTTP at `POST /mcp` uses JSON-RPC 2.0 `tools/call`, strict Pydantic v2 with `extra="forbid"`, and a 32 KB body cap. The body is authoritative and routing headers that mirror it must agree. `send_email.to` is `list[EmailStr]` with 1–5 plain addresses and no display names, commas, or newlines. Normalize Unicode (NFKC) and strip invisible Unicode characters before recipient validation and DLP. Each address must match the case-insensitive domain `company.internal` exactly or the case-insensitive verified requester address. The external-recipient taint denial takes precedence over the requester exception.
3. **Failure and limits.** All three tools fail closed before dispatch when Redis state, locking, quota, trusted metadata, or mandatory audit persistence is unavailable. Withhold read content if its taint flag fails to persist. Limits are 20 calls and 3 send attempts per run (rejected 4th send attempts do not consume the 20-call run budget) and a per-runtime token bucket of 60 requests per minute with burst 15. The local classifier is advisory, scans overlapping sliding windows up to 131,072 characters across both `read_ticket` and `lookup_internal_doc` responses, runs at most 4 jobs at once, and has a 20 ms cooperative deadline. Once a run is `"flagged"`, its classification latches monotonically. Export coverage and timeout metrics.
4. **Errors.** Return non-retryable policy denial `-32003`, auth/run expiry `-32001`, quota `-32029`, required dependency outage `-32050`, audit outage `-32051`, and uncertain downstream delivery `-32060`. The dispatch guard returns `-32001` when the run has fewer than 2.2 seconds remaining. A short lock lease remains `-32050`. Clients perform zero automatic retries on uncertain delivery. Use ordinary JSON-RPC parse, method, and parameter errors for malformed requests.
5. **Audit.** Synchronously append JSONL independently of OpenTelemetry trace sampling. Allow only `timestamp`, `run_id`, `call_id`, `tool`, `decision`, `matched_rule`, `classifier_status`, `classifier_score`, `latency_ms`, `redacted_args`, and versioned `args_fingerprint`. Use HMAC-SHA256 over canonical original arguments with keys from `AUDIT_HMAC_KEYS`. Retain the current UTC date and the prior 29 UTC dates, with an hourly cleanup sweep. Audit reads require a separate operator Bearer token. An audit outage can return a call ID without a durable event. Exclude raw text, PII, and secrets from logs, traces, and errors.
6. **Verification.** Compare direct calls to a downstream stub with calls through the gateway on the same local Docker Compose network. Use 50 warm-ups, 500 measurements, concurrency 10, 0.5–4 KB payloads with varying email text content, and a 40% `read_ticket`, 35% `lookup_internal_doc`, 25% `send_email` mix. Report per-tool and overall added p50 and p95 latency and gateway stage timings. The overall added p95 must be below 40 ms on two consecutive runs to demonstrate the target. Report per-tool values separately. Report detection and false-positive rates on 50+ labeled synthetic cases. Run the 50+ policy regression cases separately from classifier scoring.

### Design Review Summary

Each review lens evaluated the [Design Brief](design-brief.md) and shaped the Release 1 defaults above:

| Lens | Status | Finding and resolution |
| --- | --- | --- |
| Design | Completed | Clarified outage behavior and operating budget with explicit fail-closed boundaries and latency targets. |
| Codebase details | Completed | Specified classifier caps, structured JSON-RPC error codes, state persistence, and benchmark baseline. |
| Zoom-out | Completed | Established authoritative run binding and order-independent visibility of completed reads. |
| Comprehension | Completed | Defined stable caller outcomes for denial, dependency outage, and uncertain delivery. |
| Implementation readiness | Completed | Named the runtime wire contract, stages, and verification suite. |
| Structural | Completed | Defined per-run serialization, taint ordering, and zero-retry delivery semantics. |
| Trade-offs | Completed | Balanced advisory classifier coverage against availability, auditability, and privacy. |

See [README.md](../README.md#benchmarks--verification) for local Compose isolation proof, downstream invocation checks, regression tests, and measured benchmark results.
