# Airlock — Design Brief

## Problem Statement

Enterprises are hesitant to deploy autonomous LLM agents with write access to databases, internal APIs, or MCP servers because of indirect prompt injection, goal hijacking, and accidental data exfiltration. **Airlock** acts as a real-time, inline security gateway sitting between an LLM agent runtime and its downstream tools.

## Design Philosophy

- **Adversarial failure modes first:** Assume untrusted ticket text can attempt to hijack tool arguments, smuggle hidden Unicode characters, or exfiltrate secrets.
- **Deterministic authorization authority:** Semantic classifiers provide advisory telemetry and taint signals, while deterministic policy, strict schemas, and durable Redis taint state hold exclusive enforcement authority.
- **Low-latency inline enforcement:** Keep overhead under 40 ms p95 without sacrificing fail-closed guarantees or synchronous audit durability.

## Release 1 Scope

### Release 1 Execution Boundary

Protect an internal support-ticket triage agent. The agent runtime sends MCP-style JSON-RPC `tools/call` requests to an inline FastAPI gateway. The gateway is the sole tool execution path available to the runtime. The operator-only benchmark profile also reaches the synthetic tool server for its direct baseline and receives dedicated test credentials. OpenAI-compatible prompt proxying is outside Release 1.

| Tool | Responsibility and checks |
| --- | --- |
| `read_ticket(ticket_id)` | Read an in-scope ticket. Treat its content as untrusted, even when the requester is verified. |
| `lookup_internal_doc(doc_id)` | Resolve the ID against the allowlist for the active ticket before forwarding. Reject path-like or out-of-scope IDs and restricted records, including credential and secret files. |
| `send_email(to, subject, body)` | Send only to allowed recipients after the gateway passes the arguments and the ticket's prior tool calls through the outbound policy. |

### Inspection and Policy

1. **Deterministic validation.** Validate the request, tool name, and arguments with strict Pydantic schemas. Enforce ticket and document scope before calling either read tool.
2. **Semantic inspection.** Use a lightweight local classifier or pluggable sidecar model (`PromptInjectionClassifier`) to flag possible prompt injection in untrusted ticket and document content. A classifier result cannot grant tool access or override policy.
3. **Policy enforcement.** Apply rate limits and approve outbound calls only when all applicable checks pass. Normalize recipient addresses before validation. Each address must match the exact internal domain `company.internal` or the active ticket's verified requester from trusted metadata. Apply DLP to the normalized subject and body. Deny external email, including to the verified requester, whenever both read flags are set, regardless of read order. All three tools require healthy Redis state, lock and quota, trusted metadata, and durable audit admission. Withhold read content if its taint flag cannot persist. The local classifier is advisory.

The [Architecture & Operating Contract](architecture.md) defines the run and wire contracts, error codes, quota and classifier bounds, audit fields, and benchmark defaults.

Return a structured JSON-RPC policy-denial error before forwarding any blocked call. The audit record identifies the exact blocked request using the call ID, ticket run, tool, redacted arguments, and a keyed fingerprint of the original arguments, along with the matched rule and decision latency. Raw secrets and personal data are excluded from logs and error messages.

### Release 1 Proof

- Show an allowed call reaching the downstream email tool once. For each denied email scenario, show the structured denial and matching audit event, with the downstream email invocation counter at zero.
- Prove that the runtime cannot execute a tool directly and that an out-of-scope or restricted document request produces zero downstream document lookups.
- Maintain a `pytest` suite of 50+ adversarial policy regression cases using synthetic data, plus allowed controls covering ordinary triage and the verified requester exception.

### Tech Stack

Python 3.11+, FastAPI, Redis 7.4 (AOF + Lua), Pydantic v2, Docker Compose, OpenTelemetry, `pytest`, `ruff`.

### Must-Have README Proof

- Benchmark table showing **Detection Rate (%)**, **False-Positive Rate (%)**, and **Added p95 Latency** (target `< 40 ms` across two consecutive runs).
- A Mermaid architecture diagram showing the 3-layer inspection pipeline.
- One-command local setup (`docker compose up`).
