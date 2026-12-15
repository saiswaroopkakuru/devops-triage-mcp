"""Standards-compliant MCP JSON-RPC 2.0 server over stdio.

Compatible with Claude Code, OpenAI Codex CLI/Agent, and Cursor.
- Default framing: MCP standard newline-delimited JSON-RPC on stdin/stdout.
- Fallback framing: auto-detects LSP-style Content-Length headers sent by older clients.
- Never writes diagnostic output to stdout (stderr only).
- Messages are handled one at a time, in arrival order.
"""

from __future__ import annotations

import json
import re
import sys
import traceback
from typing import Any, BinaryIO

SUPPORTED_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
DEFAULT_PROTOCOL_VERSION = "2024-11-05"


def _dumps(payload: Any, indent: int | None = None) -> str:
    return json.dumps(payload, indent=indent, ensure_ascii=False, default=str)


class McpStdioServer:
    def __init__(self, *, name, version, instructions, tools=(), prompts=(), resources=(), stdout: BinaryIO | None = None):
        self.name = name
        self.version = version
        self.instructions = instructions
        self.tools = {t["name"]: t for t in tools}
        self.prompts = {p["name"]: p for p in prompts}
        self.resources = {r["uri"]: r for r in resources}
        self.framing_mode = "newline"
        self.buffer = b""
        self.stdout = stdout or sys.stdout.buffer

    # -- output -----------------------------------------------------------
    def log_error(self, message: str, err: BaseException | None = None) -> None:
        detail = f" {''.join(traceback.format_exception(type(err), err, err.__traceback__)).strip()}" if err else ""
        sys.stderr.write(f"[{self.name}] {message}{detail}\n")
        sys.stderr.flush()

    def send(self, payload: dict) -> None:
        body = _dumps(payload).encode("utf-8")
        if self.framing_mode == "content-length":
            self.stdout.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
        else:
            self.stdout.write(body + b"\n")
        self.stdout.flush()

    def send_result(self, msg_id, result) -> None:
        self.send({"jsonrpc": "2.0", "id": msg_id, "result": result})

    def send_error(self, msg_id, code: int, message: str, data=None) -> None:
        error = {"code": code, "message": message}
        if data is not None:
            error["data"] = data
        self.send({"jsonrpc": "2.0", "id": msg_id, "error": error})

    @staticmethod
    def negotiate_protocol_version(requested) -> str:
        return requested if requested in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION

    # -- dispatch ---------------------------------------------------------
    def handle_message(self, msg) -> None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            if isinstance(msg, dict) and "id" in msg:
                self.send_error(msg["id"], -32600, "Invalid JSON-RPC 2.0 request")
            return
        if "id" not in msg:
            # Notifications (notifications/initialized, notifications/cancelled) expect no response
            return

        msg_id = msg["id"]
        method = msg.get("method")
        params = msg.get("params") or {}
        try:
            handler = getattr(self, f"_m_{str(method).replace('/', '_')}", None)
            if handler is None:
                self.send_error(msg_id, -32601, f"Method not found: {method}")
                return
            handler(msg_id, params)
        except Exception as err:  # noqa: BLE001 - JSON-RPC must always answer
            self.log_error(f"Unhandled error in method {method}:", err)
            self.send_error(msg_id, -32603, str(err) or "Internal server error")

    def _m_initialize(self, msg_id, params):
        self.send_result(
            msg_id,
            {
                "protocolVersion": self.negotiate_protocol_version(params.get("protocolVersion")),
                "capabilities": {
                    "tools": {"listChanged": False},
                    "prompts": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": {"name": self.name, "version": self.version},
                "instructions": self.instructions,
            },
        )

    def _m_ping(self, msg_id, params):
        self.send_result(msg_id, {})

    def _m_tools_list(self, msg_id, params):
        tools = []
        for tool in self.tools.values():
            entry = {"name": tool["name"], "description": tool["description"], "inputSchema": tool["inputSchema"]}
            if tool.get("annotations"):
                entry["annotations"] = tool["annotations"]
            tools.append(entry)
        self.send_result(msg_id, {"tools": tools})

    def _m_tools_call(self, msg_id, params):
        tool_name = params.get("name")
        tool_args = params.get("arguments")
        if tool_args is None:
            tool_args = {}
        tool = self.tools.get(tool_name)
        if not tool:
            self.send_error(msg_id, -32602, f"Unknown tool: {tool_name}")
            return
        problem = validate_against_schema(tool_args, tool["inputSchema"])
        if problem:
            self.send_error(msg_id, -32602, f"Invalid arguments for {tool_name}: {problem}")
            return
        try:
            output = tool["handler"](**tool_args)
        except Exception as err:  # noqa: BLE001 - surfaced to the client as a tool error
            self.log_error(f"Tool {tool_name} failed:", err)
            self.send_result(
                msg_id,
                {"content": [{"type": "text", "text": f"Tool execution error in {tool_name}: {err}"}], "isError": True},
            )
            return
        if isinstance(output, dict) and isinstance(output.get("content"), list):
            self.send_result(msg_id, output)
            return
        text = output if isinstance(output, str) else _dumps(output, indent=2)
        self.send_result(msg_id, {"content": [{"type": "text", "text": text}], "isError": False})

    def _m_prompts_list(self, msg_id, params):
        prompts = [
            {"name": p["name"], "description": p["description"], "arguments": p.get("arguments") or []}
            for p in self.prompts.values()
        ]
        self.send_result(msg_id, {"prompts": prompts})

    def _m_prompts_get(self, msg_id, params):
        prompt = self.prompts.get(params.get("name"))
        if not prompt:
            self.send_error(msg_id, -32602, f"Unknown prompt: {params.get('name')}")
            return
        messages = prompt["get_messages"](params.get("arguments") or {})
        self.send_result(msg_id, {"description": prompt["description"], "messages": messages})

    def _m_resources_list(self, msg_id, params):
        resources = [
            {
                "uri": r["uri"],
                "name": r["name"],
                "description": r["description"],
                "mimeType": r.get("mimeType") or "application/json",
            }
            for r in self.resources.values()
        ]
        self.send_result(msg_id, {"resources": resources})

    def _m_resources_templates_list(self, msg_id, params):
        self.send_result(msg_id, {"resourceTemplates": []})

    def _m_resources_read(self, msg_id, params):
        uri = params.get("uri")
        res = self.resources.get(uri)
        if not res:
            self.send_error(msg_id, -32602, f"Unknown resource URI: {uri}")
            return
        content = res["read"]()
        text = content if isinstance(content, str) else _dumps(content, indent=2)
        self.send_result(
            msg_id,
            {"contents": [{"uri": res["uri"], "mimeType": res.get("mimeType") or "application/json", "text": text}]},
        )

    # -- framing ----------------------------------------------------------
    def enqueue_message(self, raw: str) -> None:
        try:
            parsed = json.loads(raw)
        except ValueError as err:
            self.send_error(None, -32700, f"Parse error: {err}")
            return
        try:
            for item in parsed if isinstance(parsed, list) else [parsed]:
                self.handle_message(item)
        except Exception as err:  # noqa: BLE001
            self.log_error("Queue processing failure:", err)

    def consume_buffer(self) -> None:
        while self.buffer:
            self.buffer = self.buffer.lstrip(b"\r\n")
            if not self.buffer:
                return
            if re.match(rb"(?i)^Content-Length:", self.buffer[:32]):
                self.framing_mode = "content-length"
                boundary = _find_header_boundary(self.buffer)
                if not boundary:
                    return  # wait for the complete header
                header_bytes, total_header_bytes = boundary
                match = re.search(rb"(?i)Content-Length:\s*(\d+)", self.buffer[:header_bytes])
                if not match:
                    self.buffer = self.buffer[total_header_bytes:]
                    self.send_error(None, -32700, "Missing Content-Length value")
                    continue
                end = total_header_bytes + int(match.group(1))
                if len(self.buffer) < end:
                    return  # wait for the complete body
                raw = self.buffer[total_header_bytes:end].decode("utf-8", errors="replace")
                self.buffer = self.buffer[end:]
                self.enqueue_message(raw)
            else:
                newline = self.buffer.find(b"\n")
                if newline == -1:
                    return  # wait for newline
                raw = self.buffer[:newline].decode("utf-8", errors="replace").strip()
                self.buffer = self.buffer[newline + 1 :]
                if raw:
                    self.enqueue_message(raw)

    def serve(self, stdin: BinaryIO | None = None) -> None:
        stream = stdin or sys.stdin.buffer
        while True:
            chunk = stream.read1(65536) if hasattr(stream, "read1") else stream.read(65536)
            if not chunk:
                return
            self.buffer += chunk
            self.consume_buffer()


def _find_header_boundary(buf: bytes):
    crlf = buf.find(b"\r\n\r\n")
    if crlf != -1:
        return crlf, crlf + 4
    lf = buf.find(b"\n\n")
    if lf != -1:
        return lf, lf + 2
    return None


def _is_number(val) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def validate_against_schema(args, schema) -> str | None:
    if not schema or schema.get("type") != "object":
        return None
    if not isinstance(args, dict):
        return "Expected an object"
    for key in schema.get("required", []):
        if args.get(key) is None:
            return f"Missing required parameter '{key}'"
    props = schema.get("properties", {})
    if schema.get("additionalProperties") is False:
        for key in args:
            if key not in props:
                return f"Unexpected parameter '{key}'"
    for key, prop in props.items():
        if key not in args:
            continue
        val = args[key]
        kind = prop.get("type")
        if kind == "string" and not isinstance(val, str):
            return f"Parameter '{key}' must be a string"
        if kind == "boolean" and not isinstance(val, bool):
            return f"Parameter '{key}' must be a boolean"
        if kind in ("number", "integer") and not _is_number(val):
            return f"Parameter '{key}' must be a number"
        if kind == "array" and not isinstance(val, list):
            return f"Parameter '{key}' must be an array"
        if "enum" in prop and val not in prop["enum"]:
            return f"Parameter '{key}' must be one of: {', '.join(map(str, prop['enum']))}"
        if kind == "array" and isinstance(prop.get("items"), dict) and "enum" in prop["items"]:
            bad = [v for v in val if v not in prop["items"]["enum"]]
            if bad:
                return f"Parameter '{key}' items must be one of: {', '.join(prop['items']['enum'])}"
    return None
