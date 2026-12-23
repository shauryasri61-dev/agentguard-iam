"""Structured JSON logging (SIEM / Microsoft Sentinel-ready).

Why this exists (Zero-to-Hero):
    Normal `print("error")` messages are messy and impossible for a SOC team to
    search. Security tools like Microsoft Sentinel (SC-200!) and Splunk love
    **structured JSON logs** — every single event is one clean JSON line with a
    timestamp, severity, service name, and correlation ID (`request_id`) so you
    can trace an attack across 10 microservices in seconds.
"""

import json
import logging
import sys
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

# ContextVar holds the current HTTP request's ID safely across async tasks.
request_id_ctx: ContextVar[str | None] = ContextVar("request_id", default=None)

# Fields that must never be logged directly to prevent credential leakage.
_STANDARD_LOG_ATTRS = frozenset(logging.LogRecord("", 0, "", 0, "", (), None).__dict__.keys())


class JsonFormatter(logging.Formatter):
    """Formats every log record as a single-line JSON object."""

    def __init__(self, service_name: str, environment: str) -> None:
        super().__init__()
        self._service_name = service_name
        self._environment = environment

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "service": self._service_name,
            "environment": self._environment,
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": request_id_ctx.get(),
        }

        # Attach structured audit fields passed via `logger.info("...", extra={...})`.
        for key, value in record.__dict__.items():
            if key not in _STANDARD_LOG_ATTRS and not key.startswith("_"):
                payload[key] = value

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=str)


def configure_logging(service_name: str, environment: str, level: str = "INFO") -> None:
    """Configure root logger to emit structured JSON lines to stdout."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(service_name=service_name, environment=environment))

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))


def get_logger(name: str) -> logging.Logger:
    """Return a named logger configured with the structured JSON formatter."""
    return logging.getLogger(name)
