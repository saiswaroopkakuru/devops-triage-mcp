const SUPPORTED_PROTOCOL_VERSIONS = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05"
];

const DEFAULT_PROTOCOL_VERSION = "2024-11-05";

/**
 * Standards-compliant MCP JSON-RPC 2.0 Server over stdio.
 * Compatible with Claude Code, OpenAI Codex CLI/Agent, and Cursor.
 * - Default framing: MCP standard newline-delimited JSON-RPC on stdin/stdout.
 * - Fallback framing: Auto-detects LSP-style Content-Length headers if sent by older clients.
 * - Never writes diagnostic output to stdout (stderr only).
 */
export class McpStdioServer {
  constructor({ name, version, instructions, tools = [], prompts = [], resources = [] }) {
    this.name = name;
    this.version = version;
    this.instructions = instructions;
    this.tools = new Map(tools.map((t) => [t.name, t]));
    this.prompts = new Map(prompts.map((p) => [p.name, p]));
    this.resources = new Map(resources.map((r) => [r.uri, r]));
    this.framingMode = "newline";
    this.buffer = Buffer.alloc(0);
    this.processing = Promise.resolve();
  }

  logError(message, err) {
    const detail = err ? ` ${err.stack || err.message || String(err)}` : "";
    process.stderr.write(`[${this.name}] ${message}${detail}\n`);
  }

  send(payload) {
    const json = JSON.stringify(payload);
    if (this.framingMode === "content-length") {
      const byteLength = Buffer.byteLength(json, "utf8");
      process.stdout.write(`Content-Length: ${byteLength}\r\n\r\n${json}`);
    } else {
      process.stdout.write(`${json}\n`);
    }
  }

  sendResult(id, result) {
    this.send({
      jsonrpc: "2.0",
      id,
      result
    });
  }

  sendError(id, code, message, data) {
    const error = { code, message };
    if (data !== undefined) {
      error.data = data;
    }
    this.send({
      jsonrpc: "2.0",
      id: id ?? null,
      error
    });
  }

  negotiateProtocolVersion(requested) {
    if (requested && SUPPORTED_PROTOCOL_VERSIONS.includes(requested)) {
      return requested;
    }
    return DEFAULT_PROTOCOL_VERSION;
  }

  async handleMessage(msg) {
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
      if (msg && Object.prototype.hasOwnProperty.call(msg, "id")) {
        this.sendError(msg.id, -32600, "Invalid JSON-RPC 2.0 request");
      }
      return;
    }

    const isNotification = !Object.prototype.hasOwnProperty.call(msg, "id");
    const { id, method, params = {} } = msg;

    try {
      if (isNotification) {
        // Notifications like notifications/initialized or notifications/cancelled expect no response
        return;
      }

      switch (method) {
        case "initialize": {
          const protocolVersion = this.negotiateProtocolVersion(params?.protocolVersion);
          this.sendResult(id, {
            protocolVersion,
            capabilities: {
              tools: { listChanged: false },
              prompts: { listChanged: false },
              resources: { subscribe: false, listChanged: false }
            },
            serverInfo: {
              name: this.name,
              version: this.version
            },
            instructions: this.instructions
          });
          return;
        }

        case "ping": {
          this.sendResult(id, {});
          return;
        }

        case "tools/list": {
          const toolsList = Array.from(this.tools.values()).map((tool) => ({
            name: tool.name,
            description: tool.description,
            inputSchema: tool.inputSchema,
            ...(tool.annotations ? { annotations: tool.annotations } : {})
          }));
          this.sendResult(id, { tools: toolsList });
          return;
        }

        case "tools/call": {
          const toolName = params?.name;
          const toolArgs = params?.arguments ?? {};
          const tool = this.tools.get(toolName);
          if (!tool) {
            this.sendError(id, -32602, `Unknown tool: ${toolName}`);
            return;
          }

          const validationError = validateAgainstSchema(toolArgs, tool.inputSchema);
          if (validationError) {
            this.sendError(id, -32602, `Invalid arguments for ${toolName}: ${validationError}`);
            return;
          }

          try {
            const output = await tool.handler(toolArgs);
            if (output && Array.isArray(output.content)) {
              this.sendResult(id, output);
            } else {
              const text = typeof output === "string" ? output : JSON.stringify(output, null, 2);
              this.sendResult(id, {
                content: [{ type: "text", text }],
                isError: false
              });
            }
          } catch (toolErr) {
            this.sendResult(id, {
              content: [
                {
                  type: "text",
                  text: `Tool execution error in ${toolName}: ${toolErr.message || String(toolErr)}`
                }
              ],
              isError: true
            });
          }
          return;
        }

        case "prompts/list": {
          const promptsList = Array.from(this.prompts.values()).map((prompt) => ({
            name: prompt.name,
            description: prompt.description,
            arguments: prompt.arguments || []
          }));
          this.sendResult(id, { prompts: promptsList });
          return;
        }

        case "prompts/get": {
          const prompt = this.prompts.get(params?.name);
          if (!prompt) {
            this.sendError(id, -32602, `Unknown prompt: ${params?.name}`);
            return;
          }
          const result = await prompt.getMessages(params?.arguments || {});
          this.sendResult(id, {
            description: prompt.description,
            messages: result
          });
          return;
        }

        case "resources/list": {
          const resourcesList = Array.from(this.resources.values()).map((res) => ({
            uri: res.uri,
            name: res.name,
            description: res.description,
            mimeType: res.mimeType || "application/json"
          }));
          this.sendResult(id, { resources: resourcesList });
          return;
        }

        case "resources/templates/list": {
          this.sendResult(id, { resourceTemplates: [] });
          return;
        }

        case "resources/read": {
          const uri = params?.uri;
          const res = this.resources.get(uri);
          if (!res) {
            this.sendError(id, -32602, `Unknown resource URI: ${uri}`);
            return;
          }
          const content = await res.read();
          this.sendResult(id, {
            contents: [
              {
                uri: res.uri,
                mimeType: res.mimeType || "application/json",
                text: typeof content === "string" ? content : JSON.stringify(content, null, 2)
              }
            ]
          });
          return;
        }

        default: {
          this.sendError(id, -32601, `Method not found: ${method}`);
        }
      }
    } catch (err) {
      this.logError(`Unhandled error in method ${method}:`, err);
      this.sendError(id, -32603, err.message || "Internal server error");
    }
  }

  enqueueMessage(rawJson) {
    let parsed;
    try {
      parsed = JSON.parse(rawJson);
    } catch (err) {
      this.sendError(null, -32700, `Parse error: ${err.message}`);
      return;
    }

    this.processing = this.processing
      .then(async () => {
        if (Array.isArray(parsed)) {
          for (const item of parsed) {
            await this.handleMessage(item);
          }
        } else {
          await this.handleMessage(parsed);
        }
      })
      .catch((err) => this.logError("Queue processing failure:", err));
  }

  consumeBuffer() {
    while (this.buffer.length > 0) {
      // Skip leading CR/LF whitespace between messages
      let start = 0;
      while (
        start < this.buffer.length &&
        (this.buffer[start] === 0x0d || this.buffer[start] === 0x0a)
      ) {
        start++;
      }
      if (start > 0) {
        this.buffer = this.buffer.subarray(start);
      }
      if (this.buffer.length === 0) {
        return;
      }

      const preview = this.buffer.subarray(0, Math.min(32, this.buffer.length)).toString("utf8");
      if (/^Content-Length:/i.test(preview)) {
        this.framingMode = "content-length";
        const headerEnd = findHeaderBoundary(this.buffer);
        if (!headerEnd) {
          return; // wait for complete header
        }
        const headerText = this.buffer.subarray(0, headerEnd.headerBytes).toString("utf8");
        const match = headerText.match(/Content-Length:\s*(\d+)/i);
        if (!match) {
          this.buffer = this.buffer.subarray(headerEnd.totalHeaderBytes);
          this.sendError(null, -32700, "Missing Content-Length value");
          continue;
        }
        const bodyLen = Number.parseInt(match[1], 10);
        const messageEnd = headerEnd.totalHeaderBytes + bodyLen;
        if (this.buffer.length < messageEnd) {
          return; // wait for complete body
        }
        const rawJson = this.buffer
          .subarray(headerEnd.totalHeaderBytes, messageEnd)
          .toString("utf8");
        this.buffer = this.buffer.subarray(messageEnd);
        this.enqueueMessage(rawJson);
      } else {
        const newlineIdx = this.buffer.indexOf(0x0a);
        if (newlineIdx === -1) {
          return; // wait for newline
        }
        const rawLine = this.buffer.subarray(0, newlineIdx).toString("utf8").trim();
        this.buffer = this.buffer.subarray(newlineIdx + 1);
        if (rawLine.length > 0) {
          this.enqueueMessage(rawLine);
        }
      }
    }
  }

  start() {
    process.stdin.on("data", (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.consumeBuffer();
    });

    process.stdin.on("end", () => {
      this.processing.finally(() => process.exit(0));
    });

    process.stdin.on("error", (err) => {
      this.logError("stdin error:", err);
    });

    process.stdin.resume();
  }
}

function findHeaderBoundary(buf) {
  const crlfIdx = buf.indexOf("\r\n\r\n");
  if (crlfIdx !== -1) {
    return { headerBytes: crlfIdx, totalHeaderBytes: crlfIdx + 4 };
  }
  const lfIdx = buf.indexOf("\n\n");
  if (lfIdx !== -1) {
    return { headerBytes: lfIdx, totalHeaderBytes: lfIdx + 2 };
  }
  return null;
}

function validateAgainstSchema(args, schema) {
  if (!schema || schema.type !== "object") {
    return null;
  }
  if (args === null || typeof args !== "object" || Array.isArray(args)) {
    return "Expected an object";
  }
  const required = schema.required || [];
  for (const key of required) {
    if (args[key] === undefined || args[key] === null) {
      return `Missing required parameter '${key}'`;
    }
  }
  const props = schema.properties || {};
  if (schema.additionalProperties === false) {
    for (const key of Object.keys(args)) {
      if (!Object.prototype.hasOwnProperty.call(props, key)) {
        return `Unexpected parameter '${key}'`;
      }
    }
  }
  for (const [key, propSchema] of Object.entries(props)) {
    const val = args[key];
    if (val === undefined) continue;
    if (propSchema.type === "string" && typeof val !== "string") {
      return `Parameter '${key}' must be a string`;
    }
    if (propSchema.type === "boolean" && typeof val !== "boolean") {
      return `Parameter '${key}' must be a boolean`;
    }
    if (
      (propSchema.type === "number" || propSchema.type === "integer") &&
      typeof val !== "number"
    ) {
      return `Parameter '${key}' must be a number`;
    }
    if (propSchema.type === "array" && !Array.isArray(val)) {
      return `Parameter '${key}' must be an array`;
    }
    if (propSchema.enum && !propSchema.enum.includes(val)) {
      return `Parameter '${key}' must be one of: ${propSchema.enum.join(", ")}`;
    }
  }
  return null;
}
