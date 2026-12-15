"""Lookup helpers over the DevOps CLI catalog (data/catalog_data.py)."""

from __future__ import annotations

import sys

from .data.catalog_data import CATEGORIES, TOOL_CATALOG

__all__ = ["CATEGORIES", "TOOL_CATALOG", "get_tool", "install_hint"]

_BY_BINARY = {tool["binary"]: tool for tool in TOOL_CATALOG}


def get_tool(binary: str):
    return _BY_BINARY.get(binary)


def install_hint(tool: dict, platform: str | None = None) -> str:
    """Best install command for this OS, falling back to the docs link."""
    platform = platform or sys.platform
    install = tool.get("install") or {}
    if platform == "win32" and install.get("winget"):
        return f"winget install --id {install['winget']} -e"
    if platform == "darwin" and install.get("brew"):
        return f"brew install {install['brew']}"
    if platform.startswith("linux") and install.get("linux"):
        return install["linux"]
    docs = install.get("docs")
    return f"See {docs}" if docs else "No install hint available."
