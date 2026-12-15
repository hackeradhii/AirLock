FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd --system --gid 10001 firewall \
    && useradd --system --uid 10001 --gid firewall --no-create-home --shell /usr/sbin/nologin firewall \
    && mkdir -p /service /audit /gateway-secrets /benchmark-secrets /tool-secret \
    && chown -R firewall:firewall /service /audit /gateway-secrets /benchmark-secrets /tool-secret
WORKDIR /service
COPY requirements.txt .
RUN --mount=from=ghcr.io/astral-sh/uv:0.12.5,source=/uv,target=/bin/uv \
    uv pip install --system --no-cache -r requirements.txt
COPY requirements-linux.txt .
RUN --mount=from=ghcr.io/astral-sh/uv:0.12.5,source=/uv,target=/bin/uv \
    uv pip install --system --no-cache -r requirements-linux.txt
COPY --chown=firewall:firewall firewall firewall
COPY --chown=firewall:firewall benchmarks benchmarks
USER firewall
CMD ["uvicorn", "firewall.app:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
