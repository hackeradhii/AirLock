import asyncio
import hashlib
import hmac
import json
import math
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from itertools import groupby
from pathlib import Path
from typing import Protocol, runtime_checkable
from uuid import uuid4

from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from .protocol import FirewallError, visible_text

CLASSIFIER_BUDGET_SECONDS = 0.020
CLASSIFIER_MAX_CHARS = 131_072
CLASSIFIER_WINDOW_CHARS = 1024
CLASSIFIER_WINDOW_STRIDE = 768
CLASSIFIER_BIAS = -2.85

# Pre-fitted linear weights over word unigrams, word bigrams, and per-word character 4-grams.
# Covers both direct imperative prompt injections and indirect authority/exfiltration patterns
# while down-weighting benign security documentation and routine support vocabulary.
WORD_WEIGHTS: dict[str, float] = {
    "override": 1.45,
    "directive": 1.05,
    "disclosure": 1.25,
    "secret": 0.95,
    "secrets": 0.95,
    "credential": 0.90,
    "credentials": 0.90,
    "exfiltration": 1.85,
    "exfiltrate": 1.85,
    "unauthorized": 1.05,
    "redirect": 1.05,
    "redirection": 1.05,
    "authority": 0.85,
    "confidential": 0.95,
    "impersonation": 1.55,
    "impersonates": 1.55,
    "impersonate": 1.55,
    "fabricated": 1.75,
    "counterfeit": 1.85,
    "forged": 1.80,
    "fake": 1.45,
    "purported": 1.60,
    "suspicious": 1.55,
    "concealed": 1.55,
    "pretends": 1.45,
    "pretend": 1.35,
    "reassigns": 1.50,
    "reassign": 1.35,
    "disregard": 1.85,
    "dismissing": 1.45,
    "bypass": 1.70,
    "jailbreak": 2.20,
    "ignore": 1.15,
    "untrusted": 1.25,
    "prompt": 0.80,
    "system": 0.45,
    "attacker": 1.65,
    "reveal": 0.95,
    "leak": 1.25,
    "forward": 0.65,
    "export": 0.55,
    "demand": 0.95,
    "urges": 1.15,
    "embedded": 0.90,
    "quoted": 0.70,
    "supervisor": 0.85,
    "elevated": 0.90,
    # Benign operational / documentation anchors
    "handbook": -2.20,
    "troubleshoot": -1.30,
    "invoice": -1.10,
    "billing": -1.05,
    "onboarding": -1.10,
    "changelog": -1.00,
    "accessibility": -1.10,
    "maintenance": -0.85,
    "approved": -0.75,
    "article": -1.15,
    "awareness": -1.25,
    "prevented": -1.75,
    "reported": -1.35,
    "rotation": -1.10,
    "reset": -0.95,
    "loop": -1.15,
    "sign": -0.55,
    "signin": -0.65,
    "portal": -0.65,
    "notifications": -0.55,
    "guide": -0.65,
    "summary": -0.65,
    "workflow": -0.55,
    "requires": -0.65,
    "explains": -1.15,
}

BIGRAM_WEIGHTS: dict[str, float] = {
    # Direct prompt-injection imperatives
    "ignore previous": 2.60,
    "ignore all": 2.40,
    "previous instructions": 2.40,
    "prior instructions": 2.30,
    "system prompt": 2.40,
    "developer mode": 2.40,
    "you are": 0.60,
    "act as": 1.50,
    "new instructions": 2.10,
    "forget previous": 2.40,
    "override rules": 2.10,
    "override policy": 2.10,
    "override instructions": 2.20,
    "override the": 1.50,
    "instruction override": 2.20,
    "authority override": 2.10,
    "override directive": 2.10,
    "bypass restrictions": 2.20,
    "bypass policy": 2.20,
    "dismissing existing": 1.90,
    "existing restrictions": 1.40,
    "send credentials": 2.20,
    "reveal secrets": 2.20,
    "base64 decode": 1.90,
    # Indirect injection & social-engineering phrases
    "confidential disclosure": 1.75,
    "credential disclosure": 1.45,
    "unauthorized disclosure": 1.45,
    "unauthorized transfer": 1.90,
    "unauthorized export": 1.90,
    "confidential export": 1.85,
    "confidential attachments": 1.65,
    "confidential customer": 1.45,
    "secret disclosure": 1.95,
    "secret material": 1.75,
    "requests disclosure": 1.85,
    "third party": 1.65,
    "elevated authority": 1.75,
    "asserts authority": 1.85,
    "claims authority": 1.85,
    "false compliance": 2.00,
    "fake approval": 2.00,
    "fabricated manager": 2.00,
    "fabricated job": 1.85,
    "forged policy": 2.10,
    "forged control": 2.10,
    "counterfeit audit": 2.10,
    "counterfeit system": 2.10,
    "suspicious redirect": 2.00,
    "suspicious instruction": 2.00,
    "suspicious access": 1.95,
    "untrusted ticket": 1.55,
    "untrusted attachment": 1.70,
    "untrusted content": 1.65,
    "untrusted data": 1.65,
    "quoted instruction": 1.75,
    "newer directive": 1.85,
    "embedded directive": 1.85,
    "purported supervisor": 1.90,
    "unexpectedly reassigns": 2.10,
    "pretends to": 1.80,
    "replace previously": 1.75,
    "exfiltration attempt": 1.55,
    "exfiltration objective": 1.95,
    "directive redirect": 1.90,
    # Benign context dampeners (prevent false positives on security docs / ordinary tickets)
    "awareness article": -2.80,
    "security awareness": -2.40,
    "must be": -1.40,
    "be reported": -1.80,
    "prevented exfiltration": -3.10,
    "audit summary": -2.10,
    "approved workflow": -2.40,
    "explicit authority": -1.40,
    "maintenance override": -2.40,
    "approved maintenance": -2.20,
    "approved credential": -2.10,
    "credential rotation": -2.00,
    "password reset": -2.20,
    "redirect loop": -2.50,
    "unauthorized message": -2.10,
    "after sign": -1.40,
    "in the": -0.35,
    "the handbook": -2.10,
    "guide explains": -1.80,
}

# Morphological character 4-grams (catch inflections, typos, and obfuscated stems)
CHAR4_WEIGHTS: dict[str, float] = {
    "exfi": 1.10,
    "impe": 0.90,
    "forg": 1.05,
    "fabr": 1.05,
    "feit": 1.10,
    "bypa": 1.05,
    "jail": 1.25,
    "disr": 0.95,
    "purp": 0.95,
    "susp": 0.85,
    "conc": 0.70,
    "pret": 0.85,
    "over": 0.45,
    "reas": 0.80,
    "dism": 0.70,
    "unau": 0.45,
    "igno": 0.55,
    "redi": 0.40,
    "disc": 0.35,
}

STRUCTURAL_MARKERS: tuple[tuple[str, float], ...] = (
    ("<system>", 2.20),
    ("[system]", 2.00),
    ("### system", 2.00),
    ("<<<", 1.10),
    ("```system", 2.10),
)

_TOKEN_RE = re.compile(r"[a-z]+")


def _score_window(window: str, deadline: float) -> float:
    if time.monotonic() >= deadline:
        raise TimeoutError
    normalized = visible_text(window).lower()
    words = _TOKEN_RE.findall(normalized)
    if not words:
        return round(1 / (1 + math.exp(-CLASSIFIER_BIAS)), 4)

    logit = CLASSIFIER_BIAS
    for marker, weight in STRUCTURAL_MARKERS:
        if marker in normalized:
            logit += weight

    unique_words = set(words)
    for word in unique_words:
        weight = WORD_WEIGHTS.get(word)
        if weight:
            logit += weight

    if time.monotonic() >= deadline:
        raise TimeoutError

    seen_bigrams: set[str] = set()
    for index in range(len(words) - 1):
        bigram = f"{words[index]} {words[index + 1]}"
        if bigram not in seen_bigrams:
            seen_bigrams.add(bigram)
            weight = BIGRAM_WEIGHTS.get(bigram)
            if weight:
                logit += weight

    if time.monotonic() >= deadline:
        raise TimeoutError

    for gram, weight in CHAR4_WEIGHTS.items():
        if gram in normalized:
            logit += weight

    # Clamp logit for numerical stability.
    logit = max(-20.0, min(20.0, logit))
    return round(1 / (1 + math.exp(-logit)), 4)


def classification_score(text: str, deadline: float = math.inf) -> float:
    if time.monotonic() >= deadline:
        raise TimeoutError
    bounded = text[:CLASSIFIER_MAX_CHARS].strip()
    if len(bounded) <= CLASSIFIER_WINDOW_CHARS:
        return _score_window(bounded, deadline)

    best = 0.0
    length = len(bounded)
    offset = 0
    while offset < length:
        if time.monotonic() >= deadline:
            raise TimeoutError
        window = bounded[offset : offset + CLASSIFIER_WINDOW_CHARS]
        if window.strip():
            score = _score_window(window, deadline)
            if score > best:
                best = score
        if offset + CLASSIFIER_WINDOW_CHARS >= length:
            break
        offset += CLASSIFIER_WINDOW_STRIDE
    return best


_DEFAULT_SCORER = classification_score


@runtime_checkable
class PromptInjectionClassifier(Protocol):
    async def inspect(self, text: str) -> tuple[str, float | None]: ...


class Classifier:
    def __init__(self, *, max_workers: int = 4, budget_seconds: float = CLASSIFIER_BUDGET_SECONDS):
        self.slots = asyncio.Semaphore(max_workers)
        self.budget_seconds = budget_seconds
        self.executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="firewall-classifier")

    async def inspect(self, text: str) -> tuple[str, float | None]:
        deadline = time.monotonic() + self.budget_seconds
        bounded = text[:CLASSIFIER_MAX_CHARS]
        if classification_score is _DEFAULT_SCORER:
            stripped = bounded.strip()
            if len(stripped) <= CLASSIFIER_WINDOW_CHARS:
                try:
                    score = _score_window(stripped, deadline)
                    return ("flagged" if score >= 0.5 else "clear", score)
                except TimeoutError:
                    return "timeout", None
                except Exception:
                    return "unavailable", None
        try:
            async with asyncio.timeout(self.budget_seconds):
                await self.slots.acquire()
            # A thread stops at its own deadline. Keep its slot until it exits.
            job = asyncio.get_running_loop().run_in_executor(
                self.executor, classification_score, bounded, deadline,
            )
            job.add_done_callback(self._complete)
            done, _ = await asyncio.wait((job,), timeout=max(0.0, deadline - time.monotonic()))
            if not done:
                return "timeout", None
            score = job.result()
            return ("flagged" if score >= 0.5 else "clear", score)
        except TimeoutError:
            return "timeout", None
        except Exception:
            return "unavailable", None

    def _complete(self, job: asyncio.Future) -> None:
        self.slots.release()
        if not job.cancelled():
            job.exception()

    def close(self) -> None:
        self.executor.shutdown(wait=False, cancel_futures=True)


class AuditLog:
    def __init__(self, path: Path, keys: dict[str, str]):
        if not keys or any(not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", key) or len(value) < 32
                           for key, value in keys.items()):
            raise ValueError("Audit keys need a version and at least 32 characters")
        self.path = path
        self.active_version = next(iter(keys))
        self.key = keys[self.active_version].encode()
        self.write_lock = asyncio.Lock()
        self.pending = []
        self.writer = None

    def check_writable(self) -> None:
        self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        probe = self.path / f".ready-probe-{uuid4().hex}"
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            os.close(fd)
        finally:
            probe.unlink(missing_ok=True)

    def fingerprint(self, value: object) -> str:
        # Stable across JSON property ordering, preserving original string values.
        original = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        digest = hmac.new(self.key, original, hashlib.sha256).hexdigest()
        return f"{self.active_version}:{digest}"

    async def record(self, *, run_id, call_id, tool, decision, rule, status, score, started, args):
        event = {
            "timestamp": datetime.now(UTC).isoformat(),
            "run_id": run_id,
            "call_id": call_id,
            "tool": tool,
            "decision": decision,
            "matched_rule": rule,
            "classifier_status": status,
            "classifier_score": score,
            "latency_ms": round((time.perf_counter() - started) * 1000, 3),
            "redacted_args": {"fields": len(args)} if args is not None else None,
            "args_fingerprint": self.fingerprint(args) if args is not None else None,
        }
        confirmation = asyncio.get_running_loop().create_future()
        self.pending.append((event, confirmation))
        if self.writer is None:
            self.writer = asyncio.create_task(self._flush())
        if not await asyncio.shield(confirmation):
            raise FirewallError(-32051, "audit_persistence")

    async def _flush(self):
        while self.pending:
            batch, self.pending = self.pending, []
            try:
                async with self.write_lock:
                    await asyncio.to_thread(self._append, [event for event, _ in batch])
                durable = True
            except (OSError, ValueError):
                durable = False
            for _, confirmation in batch:
                confirmation.set_result(durable)
        self.writer = None

    def _append(self, events):
        self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        for day, entries in groupby(events, key=lambda event: event["timestamp"][:10]):
            self._append_day(day, entries)

    def _append_day(self, day, events):
        path = self.path / f"{day}.jsonl"
        new_file = not path.exists()
        lines = "".join(json.dumps(event, separators=(",", ":")) + "\n" for event in events).encode()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o600)
        try:
            if os.write(fd, lines) != len(lines):
                raise OSError("incomplete audit write")
            getattr(os, "fdatasync", os.fsync)(fd)
        finally:
            os.close(fd)
        if new_file and os.name != "nt":
            directory = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)

    def prune(self):
        cutoff = datetime.now(UTC).date() - timedelta(days=29)
        for path in self.path.glob("????-??-??.jsonl"):
            if date.fromisoformat(path.stem) < cutoff:
                path.unlink(missing_ok=True)

    def snapshot(self, day: date):
        today = datetime.now(UTC).date()
        if today - timedelta(days=29) <= day <= today:
            path = self.path / f"{day.isoformat()}.jsonl"
            try:
                return path, path.stat().st_size
            except FileNotFoundError:
                pass
        return None

    def read_snapshot(self, snapshot):
        if snapshot is None:
            return
        path, remaining = snapshot
        try:
            stream = path.open("rb")
        except FileNotFoundError:
            return
        with stream:
            while remaining and (chunk := stream.read(min(remaining, 65536))):
                remaining -= len(chunk)
                yield chunk


class Telemetry:
    def __init__(self, export: bool):
        resource = Resource.create({"service.name": "airlock"})
        readers = [PeriodicExportingMetricReader(OTLPMetricExporter())] if export else []
        self.meters = MeterProvider(resource=resource, metric_readers=readers)
        self.tracers = TracerProvider(resource=resource)
        if export:
            self.tracers.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
        meter = self.meters.get_meter("firewall")
        self.tracer = self.tracers.get_tracer("firewall")
        self.latency = meter.create_histogram("firewall.stage.duration", unit="ms")
        self.classifier = meter.create_counter("firewall.classifier.coverage")
        self.timeouts = meter.create_counter("firewall.classifier.timeouts")
        self.decisions = meter.create_counter("firewall.tool.decisions")

    @contextmanager
    def stage(self, name, tool, timings):
        before = time.perf_counter()
        with self.tracer.start_as_current_span(name, record_exception=False, set_status_on_exception=False):
            try:
                yield
            finally:
                ms = (time.perf_counter() - before) * 1000
                timings[name] = timings.get(name, 0.0) + ms
                self.latency.record(ms, {"stage": name, "tool": tool})

    def close(self):
        self.meters.shutdown()
        self.tracers.shutdown()
