PYTHON ?= python
COMPOSE ?= docker compose
GATEWAY_PORT ?= 8000

.PHONY: help install lint test test-policy up down ready smoke benchmark compose-check

help:
	@echo "Airlock — common development targets:"
	@echo "  make install        Install Airlock in editable mode with dev dependencies"
	@echo "  make lint           Run ruff linter across firewall/, benchmarks/, and tests/"
	@echo "  make test           Run pytest suite"
	@echo "  make test-policy    Run the 56 policy-denial regression cases"
	@echo "  make compose-check  Validate compose.yaml syntax"
	@echo "  make up             Build and start the Airlock Compose stack"
	@echo "  make down           Stop the Airlock Compose stack"
	@echo "  make ready          Check gateway /ready endpoint"
	@echo "  make smoke          Run isolated Compose verification smoke test"
	@echo "  make benchmark      Run two-run latency & classifier benchmark"

install:
	$(PYTHON) -m pip install -e . -r requirements-dev.txt ruff

lint:
	ruff check firewall benchmarks tests

test:
	$(PYTHON) -m pytest -v

test-policy:
	$(PYTHON) -m pytest -q -k test_policy_never_dispatches

compose-check:
	$(COMPOSE) config --quiet

up:
	GATEWAY_PORT=$(GATEWAY_PORT) $(COMPOSE) up -d --build --wait

down:
	$(COMPOSE) down

ready:
	$(PYTHON) -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:$(GATEWAY_PORT)/ready').read().decode())"

smoke:
	GATEWAY_PORT=$(GATEWAY_PORT) $(PYTHON) -m benchmarks.smoke verify-compose

benchmark:
	$(COMPOSE) --profile benchmark build
	$(COMPOSE) --profile benchmark run --rm -T benchmark python -m benchmarks.run --two-runs > benchmark-results.json
