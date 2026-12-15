"""Register the server with MCP clients (Claude Code, OpenAI Codex, Cursor).

Usage: devops-triage-mcp setup [--print] [--project DIR] [--user] [--dry-run]
"""

from __future__ import annotations

import json
import os
import re
import sys

# The absolute interpreter path works whether the package was installed with pipx, pip, or a venv,
# without relying on the client's PATH.
PYTHON = sys.executable.replace("\\", "/")
ARGS = ["-m", "devops_triage_mcp"]


def json_server_entry() -> dict:
    return {"command": PYTHON, "args": list(ARGS)}


def codex_toml_block() -> str:
    return "\n".join(
        [
            "[mcp_servers.devops_triage]",
            f"command = {json.dumps(PYTHON)}",
            f"args = {json.dumps(ARGS)}",
            "startup_timeout_sec = 15",
            "tool_timeout_sec = 900",
        ]
    )


def _write(path: str, content: str, dry_run: bool) -> dict:
    if not dry_run:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
    return {"filePath": path, "updated": not dry_run, "content": content}


def merge_json_mcp_file(path: str, dry_run: bool = False) -> dict:
    current: dict = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            current = json.load(fh)
    if not isinstance(current.get("mcpServers"), dict):
        current["mcpServers"] = {}
    current["mcpServers"]["devops-triage"] = json_server_entry()
    return _write(path, json.dumps(current, indent=2) + "\n", dry_run)


def merge_codex_toml_file(path: str, dry_run: bool = False) -> dict:
    existing = ""
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            existing = fh.read()
    block = codex_toml_block()
    section = re.compile(r"\[mcp_servers\.devops_triage\][\s\S]*?(?=\r?\n\[|$)")
    if section.search(existing):
        content = section.sub(lambda _m: block, existing, count=1)
    else:
        content = f"{existing.strip()}\n\n{block}\n" if existing.strip() else f"{block}\n"
    return _write(path, content, dry_run)


def print_instructions() -> None:
    snippet = json.dumps({"mcpServers": {"devops-triage": json_server_entry()}}, indent=2)
    cmd = f'"{PYTHON}" -m devops_triage_mcp'
    print(
        f"""=== devops-triage MCP Setup (Claude Code, OpenAI Codex, Cursor) ===

Server command: {cmd}

1) Claude Code (CLI one-liner):
   claude mcp add --scope user devops-triage -- {cmd}

   Or project .mcp.json:
{snippet}

2) OpenAI Codex (CLI one-liner or ~/.codex/config.toml):
   codex mcp add devops-triage -- {cmd}

   Or add to ~/.codex/config.toml (or .codex/config.toml):
{codex_toml_block()}

3) Cursor (.cursor/mcp.json or ~/.cursor/mcp.json):
{snippet}"""
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    dry_run = "--dry-run" in args
    install_user = "--user" in args
    project_idx = args.index("--project") if "--project" in args else -1

    if "--print" in args or (project_idx == -1 and not install_user):
        print_instructions()
        return 0

    actions = []
    if project_idx != -1:
        nxt = args[project_idx + 1] if project_idx + 1 < len(args) else "."
        project_dir = os.path.abspath(nxt if not nxt.startswith("--") else ".")
        actions.append(merge_json_mcp_file(os.path.join(project_dir, ".mcp.json"), dry_run))
        actions.append(merge_json_mcp_file(os.path.join(project_dir, ".cursor", "mcp.json"), dry_run))
        actions.append(merge_codex_toml_file(os.path.join(project_dir, ".codex", "config.toml"), dry_run))
    if install_user:
        home = os.path.expanduser("~")
        actions.append(merge_json_mcp_file(os.path.join(home, ".cursor", "mcp.json"), dry_run))
        actions.append(merge_codex_toml_file(os.path.join(home, ".codex", "config.toml"), dry_run))

    for act in actions:
        print(f"{'Wrote' if act['updated'] else '[Dry-Run] Would write'}: {act['filePath']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
