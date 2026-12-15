"""Airlock — inline tool execution firewall for support-ticket triage agents."""

from .app import Gateway, app
from .inspection import AuditLog, Classifier, PromptInjectionClassifier, Telemetry
from .protocol import FirewallError
from .state import RunState

__version__ = "1.0.0"

__all__ = [
    "AuditLog",
    "Classifier",
    "FirewallError",
    "Gateway",
    "PromptInjectionClassifier",
    "RunState",
    "Telemetry",
    "__version__",
    "app",
]
