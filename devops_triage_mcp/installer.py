"""Install one catalog tool with the OS package manager.

Package IDs come only from the catalog, never from caller input, so nothing user-supplied
reaches the installer's argv. Without confirm=True it only returns the plan.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time

from .catalog import get_tool, install_hint
from .runner import IS_WINDOWS, _decode, build_invocation, build_path_index, resolve_executable

_LINUX_APT = re.compile(r"^sudo apt-get install -y ([\w.+-]+(?: [\w.+-]+)*)$")
_PIPX = re.compile(r"^pipx install( --include-deps)? ([\w-]+)$")
_REGISTRY_PATH_KEYS = [
    r"HKCU\Environment",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
]


def _read_registry_path(key: str) -> list[str]:
    reg = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "reg.exe")
    try:
        out = subprocess.run(
            [reg, "query", key, "/v", "Path"],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    match = re.search(r"^\s*Path\s+REG_(?:EXPAND_)?SZ\s+(.*)$", out, re.I | re.M)
    value = match.group(1) if match else ""
    return re.sub(r"%([^%]+)%", lambda m: os.environ.get(m.group(1), m.group(0)), value).split(";")


def refresh_process_path() -> None:
    """Installers update the user/machine PATH in the registry, which a running process never sees.

    Append new absolute entries (plus winget's Links dir) to this server's PATH so a freshly
    installed tool is usable without restarting the MCP client.
    """
    if not IS_WINDOWS:
        return
    local = os.environ.get("LOCALAPPDATA")
    links = os.path.join(local, "Microsoft", "WinGet", "Links") if local else None
    candidates = [*(_d for key in _REGISTRY_PATH_KEYS for _d in _read_registry_path(key)), links]
    current = (os.environ.get("PATH") or "").split(os.pathsep)
    known = {p.lower().rstrip("\\") for p in current}
    added = []
    for raw in candidates:
        directory = (raw or "").strip().strip('"')
        norm = directory.lower().rstrip("\\")
        if directory and os.path.isabs(directory) and os.path.isdir(directory) and norm not in known:
            known.add(norm)
            added.append(directory)
    if added:
        os.environ["PATH"] = os.pathsep.join([p for p in current if p] + added)


def plan_install(tool: dict, platform: str | None = None, path_index=None) -> dict:
    """Pick the package-manager command for this OS: {manager, binary, args} or {manual}."""
    platform = platform or sys.platform
    path_index = path_index if path_index is not None else build_path_index()
    install = tool.get("install") or {}
    winget, brew, linux = install.get("winget"), install.get("brew"), install.get("linux")

    def has(binary: str) -> bool:
        return bool(resolve_executable(binary, path_index))

    if platform == "win32" and winget and has("winget"):
        return {
            "manager": "winget",
            "binary": "winget",
            "args": [
                "install", "--id", winget, "-e", "--source", "winget",
                "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity", "--silent",
            ],
        }
    if platform == "darwin" and brew and has("brew"):
        return {"manager": "brew", "binary": "brew", "args": ["install", *brew.split(" ")]}
    pipx = _PIPX.match(linux) if linux else None
    if pipx and has("pipx"):
        return {"manager": "pipx", "binary": "pipx", "args": ["install", *(["--include-deps"] if pipx.group(1) else []), pipx.group(2)]}
    apt = _LINUX_APT.match(linux) if linux and platform.startswith("linux") else None
    if apt and has("sudo") and has("apt-get"):
        # -n: fail fast instead of hanging on a password prompt
        return {"manager": "apt-get", "binary": "sudo", "args": ["-n", "apt-get", "install", "-y", *apt.group(1).split(" ")]}
    return {"manual": install_hint(tool, platform)}


def _clean_output(text: str, max_lines: int = 20) -> str:
    lines = []
    for raw in re.split(r"[\r\n]+", text or ""):
        line = re.sub(r"[^\x20-\x7E]", "", raw).strip()
        if not line or re.fullmatch(r"[-\\|/ ]+", line):
            continue
        if re.fullmatch(r"[\d.]+\s*(KB|MB|GB)\s*/\s*[\d.]+\s*(KB|MB|GB)", line, re.I):
            continue
        lines.append(line)
    return "\n".join(lines[-max_lines:])


def _run(binary: str, args: list[str], timeout_s: float) -> dict:
    resolved = resolve_executable(binary)
    if not resolved:
        return {"ok": False, "exitCode": 127, "timedOut": False, "output": f"'{binary}' not found on PATH."}
    invocation, error = build_invocation(resolved, args)
    if error:
        return {"ok": False, "exitCode": None, "timedOut": False, "output": error}
    env = {**os.environ, "NO_COLOR": "1", "HOMEBREW_NO_AUTO_UPDATE": "1", "DEBIAN_FRONTEND": "noninteractive"}
    try:
        proc = subprocess.run(
            invocation,
            cwd=os.path.expanduser("~"),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout_s,
            creationflags=subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0,
        )
    except subprocess.TimeoutExpired as exc:
        return {"ok": False, "exitCode": 1, "timedOut": True, "output": _clean_output(_decode(exc.stdout) + "\n" + _decode(exc.stderr))}
    except OSError as exc:
        return {"ok": False, "exitCode": 1, "timedOut": False, "output": str(exc)}
    return {
        "ok": proc.returncode == 0,
        "exitCode": proc.returncode,
        "timedOut": False,
        "output": _clean_output(_decode(proc.stdout) + "\n" + _decode(proc.stderr)),
    }


def install_devops_tool(binary, confirm: bool = False, timeout_ms: int = 600000) -> dict:
    tool = get_tool(str(binary or "").lower())
    if not tool:
        return {"ok": False, "error": f"'{binary}' is not in the DevOps tool catalog. Read devops://catalog/tools for valid names."}

    refresh_process_path()
    path_index = build_path_index()
    existing = resolve_executable(tool["binary"], path_index)
    if existing:
        return {"ok": True, "binary": tool["binary"], "name": tool["name"], "status": "already-installed", "path": existing}

    plan = plan_install(tool, sys.platform, path_index)
    if "manual" in plan:
        return {
            "ok": False,
            "binary": tool["binary"],
            "name": tool["name"],
            "status": "manual-install-required",
            "reason": "No supported package manager can install this tool here.",
            "instructions": plan["manual"],
        }

    command = " ".join([plan["binary"], *plan["args"]])
    if not confirm:
        return {
            "ok": True,
            "binary": tool["binary"],
            "name": tool["name"],
            "status": "plan",
            "manager": plan["manager"],
            "command": command,
            "next": "Ask the user to approve this install, then call devops_install_tool again with confirm=true.",
            "notes": (
                ["Some installers (Docker Desktop, AWS CLI, Azure CLI) show a Windows UAC prompt that the user must accept."]
                if IS_WINDOWS
                else []
            ),
        }

    limit_ms = min(max(int(timeout_ms or 600000), 60000), 1800000)
    started = time.monotonic()
    result = _run(plan["binary"], plan["args"], limit_ms / 1000)

    refresh_process_path()
    installed_path = resolve_executable(tool["binary"])
    version = None
    if installed_path and tool.get("version"):
        version = (_run(tool["binary"], tool["version"], 15)["output"].split("\n")[0]) or "installed"

    if installed_path:
        status = "installed"
    elif result["ok"]:
        status = "installed-restart-needed"
    else:
        status = "timed-out" if result["timedOut"] else "failed"

    report = {
        "ok": result["ok"] or bool(installed_path),
        "binary": tool["binary"],
        "name": tool["name"],
        "status": status,
        "manager": plan["manager"],
        "command": command,
        "exitCode": result["exitCode"],
        "durationMs": int((time.monotonic() - started) * 1000),
        "path": installed_path,
        "version": version,
        "output": result["output"],
    }
    if not installed_path and result["ok"]:
        report["note"] = (
            "Install finished but the tool is not on this server's PATH yet. Restart the MCP client "
            "(Claude Code / Cursor / Codex) to pick up the new PATH."
        )
    return report
