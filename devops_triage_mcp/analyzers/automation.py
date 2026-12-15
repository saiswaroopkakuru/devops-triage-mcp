"""Generates concrete, drop-in DevOps automation artifacts from a root-cause triage finding."""

from __future__ import annotations

import copy

from ..data.automation_data import AUTOMATION_TEMPLATES


def _fill(value, tokens: dict):
    if isinstance(value, str):
        for token, replacement in tokens.items():
            value = value.replace(token, replacement)
        return value
    if isinstance(value, list):
        return [_fill(v, tokens) for v in value]
    if isinstance(value, dict):
        return {k: _fill(v, tokens) for k, v in value.items()}
    return value


def generate_automation_blueprint(
    template: str = "self-healing-deploy",
    serviceName: str = "app",
    namespace: str = "production",
    containerPort: int = 8080,
    memoryLimitMi: int = 512,
    failureId: str = "GENERIC",
) -> dict:
    blueprint = AUTOMATION_TEMPLATES.get(template) or AUTOMATION_TEMPLATES["self-healing-deploy"]
    tokens = {
        "__SERVICE_NAME__": str(serviceName),
        "__NAMESPACE__": str(namespace),
        "__CONTAINER_PORT__": str(int(containerPort)),
        "__MEMORY_LIMIT_MI__": str(int(memoryLimitMi)),
        "__HEAP_MI__": str(int(memoryLimitMi) * 3 // 4),
        "__FAILURE_ID__": str(failureId),
    }
    return _fill(copy.deepcopy(blueprint), tokens)
