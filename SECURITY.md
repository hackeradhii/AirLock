# Security Policy

## Scope & Threat Model

Airlock is a Release 1 inline security gateway designed to enforce deterministic tool-execution policy, order-independent taint tracking, DLP, rate limiting, and fail-closed audit durability between a support-ticket triage agent runtime and downstream MCP tools.

Please review the [Deployment Boundary](README.md#deployment-boundary) and [Production Scale-Out & Known Limitations](README.md#production-scale-out--known-limitations) sections before deploying outside local Docker Compose environments. In particular:

- The bundled `firewall/demo_tools.py` server and `firewall/demo_secrets.py` generator are **synthetic demo components** for local verification and benchmarking—never expose them in production.
- The built-in local n-gram classifier is **advisory**; deterministic policy and taint state retain exclusive authorization authority.
- Terminate TLS at the agent-facing edge and isolate each agent run's conversation context.

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |

## Reporting a Vulnerability

If you discover a policy bypass, DLP evasion, authentication/isolation weakness, or fail-open condition in Airlock:

1. **Do not** open a public GitHub issue with exploit details.
2. Use GitHub's **Private Vulnerability Reporting** ("Security" tab -> "Report a vulnerability") on this repository, or contact the maintainer privately.
3. Include a minimal reproduction (payload, request headers/body, expected vs. actual JSON-RPC error code or audit event).

We aim to acknowledge reports within 48 hours and provide a fix or mitigation plan promptly.
