"""MCP tools, prompts, and resources exposed by the devops-triage server."""

from __future__ import annotations

import copy
import os

from .analyzers.automation import generate_automation_blueprint
from .analyzers.cicd import triage_cicd
from .analyzers.docker import triage_docker
from .analyzers.incident import triage_incident
from .analyzers.kubernetes import triage_kubernetes
from .catalog import install_hint
from .data.catalog_data import CATEGORIES, TOOL_CATALOG
from .data.playbook_data import COMMAND_PLAYBOOK
from .data.schemas_data import PROMPT_DEFINITIONS, RESOURCE_DEFINITIONS, TOOL_DEFINITIONS
from .data.signatures_data import FAILURE_SIGNATURES
from .installer import install_devops_tool
from .runner import execute_devops_command, inspect_devops_environment, parse_command_string
from .signatures import extract_generic_error_lines, match_failure_signatures


def _env_check(cwd=None, categories=None, checkConnectivity=True):
    return inspect_devops_environment(cwd or os.getcwd(), categories=categories or [], check_connectivity=checkConnectivity)


def _run_command(command, cwd=None, allowWrite=False, timeoutMs=25000):
    parsed = parse_command_string(command)
    result = execute_devops_command(
        parsed["binary"], parsed["args"], cwd=cwd or os.getcwd(), allow_write=allowWrite, timeout_ms=timeoutMs
    )
    if result["ok"]:
        return {"execution": result, "autoTriage": None}

    output = f"{result['stdout']}\n{result['stderr']}".strip()
    matches = match_failure_signatures(output)
    error_lines = extract_generic_error_lines(output, 8)
    top = matches[0] if matches else {}
    if top:
        what = top["title"]
    elif result.get("blocked"):
        what = "Command blocked by read-only safety guardrail"
    else:
        what = f"Command exited with code {result['exitCode']}"
    if top:
        fixes = top["fixSteps"]
    elif result.get("missingBinary") and result.get("installHint"):
        fixes = [f"Install {result['binary']}: {result['installHint']}"]
    else:
        fixes = []
    return {
        "execution": result,
        "autoTriage": {
            "detected": bool(matches or error_lines),
            "where": top.get("layer") or f"CLI :: {result['binary']}",
            "what": what,
            "rootCause": top.get("rootCause") or result["stderr"] or "Non-zero command exit.",
            "suggestedFixes": fixes,
            "automationStrategy": top.get("automation", {}).get("strategy"),
            "errorLines": error_lines,
        },
    }


def _install_tool(binary, confirm=False, timeoutMs=600000):
    return install_devops_tool(binary, confirm=confirm, timeout_ms=timeoutMs)


_HANDLERS = {
    "devops_env_check": _env_check,
    "devops_run_command": _run_command,
    "devops_install_tool": _install_tool,
    "triage_cicd": triage_cicd,
    "triage_docker": triage_docker,
    "triage_kubernetes": triage_kubernetes,
    "triage_incident": triage_incident,
    "generate_automation": generate_automation_blueprint,
}


def _user_text(text: str) -> list[dict]:
    return [{"role": "user", "content": {"type": "text", "text": text}}]


def _extra(label: str, value: str) -> str:
    return f"\n\n{label}:\n{value}" if value else ""


_PROMPT_MESSAGES = {
    "triage-broken-cicd": lambda a: _user_text(
        "Use the devops-triage MCP tools (`devops_env_check`, `triage_cicd`, and `generate_automation`) to diagnose our "
        "broken CI/CD pipeline."
        + _extra("Input / Run reference", a.get("log_or_run_id", ""))
        + "\n\nReport clearly:\n1. WHERE the triage is happening (provider, workflow file, job, step, architectural layer)"
        "\n2. WHAT failed (failure ID, exit code, exact evidence lines)\n3. ROOT CAUSE (why it happened and commands to verify)"
        "\n4. HOW TO FIX & AUTOMATE (immediate fix + drop-in CI preflight or self-healing workflow)."
    ),
    "triage-broken-docker": lambda a: _user_text(
        "Use `triage_docker` and `generate_automation` (template `docker-hardening`) to find why our Docker build or "
        "container is broken."
        + _extra("Target / Error", a.get("target", ""))
        + "\n\nExplain where it failed, what the exit code/error means, the root cause, the exact fix, and how to automate "
        "prevention."
    ),
    "triage-broken-k8s": lambda a: _user_text(
        f"Use `triage_kubernetes` in namespace '{a.get('namespace') or 'default'}' and `generate_automation` to pinpoint "
        "the root cause of our Kubernetes issue."
        + _extra("Resource / Logs", a.get("resource_or_logs", ""))
        + "\n\nInclude: exact K8s layer where failure occurs, failure classification, root cause, safe remediation "
        "commands, and automated rollback/resilience YAML."
    ),
    "full-devops-triage-and-automate": lambda a: _user_text(
        "Run `devops_env_check` followed by `triage_incident` to correlate failures across CI/CD, Docker, and Kubernetes."
        + _extra("Observed symptom / logs", a.get("symptom", ""))
        + "\n\nDeliver:\n1. Causal chain across layers & exact location where triage is happening\n2. Primary root cause vs "
        "downstream symptoms\n3. Immediate remediation commands\n4. Automation files from `generate_automation` to "
        "prevent recurrence."
    ),
}


def _tool_catalog_resource() -> list[dict]:
    out = []
    for tool in TOOL_CATALOG:
        binary = tool["binary"]
        out.append(
            {
                "binary": binary,
                "name": tool["name"],
                "category": CATEGORIES[tool["category"]],
                "purpose": tool["purpose"],
                "versionCommand": " ".join([binary, *tool["version"]]) if tool.get("version") else None,
                "readOnlyCommands": [f"{binary} <any args>"]
                if tool.get("anyArgs")
                else [" ".join([binary, *p]) for p in tool.get("readOnly") or []],
                "blockedArgs": tool.get("blockedArgs") or [],
                "remediationWithAllowWrite": bool(tool.get("remediation")),
                "install": {
                    "windows": install_hint(tool, "win32"),
                    "macos": install_hint(tool, "darwin"),
                    "linux": install_hint(tool, "linux"),
                },
            }
        )
    return out


def _signatures_resource() -> list[dict]:
    return [
        {**{k: v for k, v in sig.items() if k != "patterns"}, "patternCount": len(sig["patterns"])} for sig in FAILURE_SIGNATURES
    ]


_RESOURCE_READERS = {
    "devops://catalog/tools": _tool_catalog_resource,
    "devops://catalog/commands": lambda: COMMAND_PLAYBOOK,
    "devops://catalog/failure-signatures": _signatures_resource,
}


def create_registry() -> dict:
    tools = []
    for definition in TOOL_DEFINITIONS:
        tool = copy.deepcopy(definition)
        props = tool["inputSchema"].get("properties", {})
        # Catalog-derived parts are computed so they never drift from the catalog.
        if tool["name"] == "devops_env_check":
            tool["description"] = (
                f"Check all {len(TOOL_CATALOG)} DevOps CLIs this server knows (source control & CI/CD, containers, "
                "Kubernetes & GitOps, IaC, cloud CLIs, security scanners, linters, observability, runtimes/build, "
                "utilities): installed or not, version/health, Docker/Kubernetes/GitHub reachability, OS-specific install "
                "commands for anything missing, and which missing tools this workspace actually needs based on its "
                "CI/CD, Docker, Kubernetes, Terraform, Ansible, and build files."
            )
            props["categories"]["items"]["enum"] = list(CATEGORIES)
        elif tool["name"] == "devops_install_tool":
            props["binary"]["enum"] = [t["binary"] for t in TOOL_CATALOG]
        tool["handler"] = _HANDLERS[tool["name"]]
        tools.append(tool)

    prompts = [{**p, "get_messages": _PROMPT_MESSAGES[p["name"]]} for p in PROMPT_DEFINITIONS]
    resources = [{**r, "read": _RESOURCE_READERS[r["uri"]]} for r in RESOURCE_DEFINITIONS]
    return {"tools": tools, "prompts": prompts, "resources": resources}
