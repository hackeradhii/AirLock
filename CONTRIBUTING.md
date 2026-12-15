# Contributing to Airlock

Thank you for your interest in improving Airlock. This guide covers local development setup, quality gates, and contribution expectations.

## Local Setup

Requires **Python 3.11+** (tested on Python 3.13) and **Docker Compose** (or compatible runtime).

```sh
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e . -r requirements-dev.txt ruff
```

## Verification Checklist

Before opening a pull request, make sure every check passes cleanly:

```sh
# 1. Lint
ruff check firewall benchmarks tests

# 2. Unit & integration tests (set TEST_REDIS_URL to run real Redis AOF tests with 0 skips)
pytest -v

# 3. Validate Compose topology
docker compose config --quiet

# 4. Run end-to-end Compose isolation smoke test
docker compose up -d --build --wait
python -m benchmarks.smoke verify-compose
docker compose down
```

If your change affects gateway hot paths, policy rules, DLP regexes, or the advisory classifier, also re-run the two-run Compose benchmark and verify `met_two_run_target` remains `true` (`< 40 ms` overall added p95 across two consecutive runs):

```sh
docker compose --profile benchmark build
docker compose --profile benchmark run --rm -T benchmark python -m benchmarks.run --two-runs > benchmark-results.json
```

## Coding & Architecture Guidelines

- **Fail-closed by default:** Never allow a dependency failure (Redis, metadata service, or audit persistence) to admit a tool call.
- **Deterministic authority:** Advisory classifiers must never grant tool access or override deterministic policy rules.
- **No secret/PII leakage:** Never log or return raw tool arguments, email bodies, secrets, or personal data in errors, audit records, or traces.
- **Keep Release 1 self-contained:** Preserve one-command `docker compose up` reproducibility and avoid unnecessary external runtime dependencies.
- **Add regression tests:** Every policy rule, DLP pattern, or bug fix should ship with a targeted `pytest` case in `tests/`.
