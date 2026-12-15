"""Entry point: `devops-triage-mcp` / `python -m devops_triage_mcp` starts the stdio MCP server."""

from __future__ import annotations

import json
import platform
import sys

from . import __version__
from .registry import create_registry
from .server import McpStdioServer

SERVER_NAME = "devops-triage"
SERVER_INSTRUCTIONS = (
    "DevOps command runner, cross-stack root-cause triage (CI/CD pipelines, Docker containers/builds, Kubernetes "
    "clusters/workloads), and remediation automation generator. Use `triage_incident` for cross-stack failures, "
    "`triage_cicd` / `triage_docker` / `triage_kubernetes` for targeted diagnostics, `devops_run_command` for guarded "
    "CLI execution, `devops_install_tool` to install missing CLIs, and `generate_automation` for drop-in prevention & "
    "self-healing workflows."
)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "setup":
        from .setup_clients import main as setup_main

        return setup_main(argv[1:])
    if "--version" in argv or "-v" in argv:
        print(f"{SERVER_NAME} v{__version__}")
        return 0

    registry = create_registry()
    if "--self-check" in argv:
        summary = {
            "server": SERVER_NAME,
            "version": __version__,
            "pythonVersion": platform.python_version(),
            "platform": sys.platform,
            "tools": [t["name"] for t in registry["tools"]],
            "prompts": [p["name"] for p in registry["prompts"]],
            "resources": [r["uri"] for r in registry["resources"]],
        }
        print(json.dumps(summary, indent=2))
        return 0

    McpStdioServer(name=SERVER_NAME, version=__version__, instructions=SERVER_INSTRUCTIONS, **registry).serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
