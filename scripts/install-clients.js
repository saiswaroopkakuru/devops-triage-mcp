#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SERVER_ENTRY = path.resolve(__dirname, "..", "src", "index.js").replace(/\\/g, "/");

function buildJsonServerEntry() {
  return {
    command: "node",
    args: [SERVER_ENTRY]
  };
}

function buildCodexTomlBlock() {
  return [
    "[mcp_servers.devops_triage]",
    'command = "node"',
    `args = ["${SERVER_ENTRY}"]`,
    "startup_timeout_sec = 15",
    "tool_timeout_sec = 900"
  ].join("\n");
}

function mergeJsonMcpFile(filePath, { dryRun = false } = {}) {
  let current = {};
  if (fs.existsSync(filePath)) {
    current = JSON.parse(fs.readFileSync(filePath, "utf8"));
  }
  if (!current.mcpServers || typeof current.mcpServers !== "object") {
    current.mcpServers = {};
  }
  current.mcpServers["devops-triage"] = buildJsonServerEntry();
  const formatted = `${JSON.stringify(current, null, 2)}\n`;

  if (!dryRun) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, formatted, "utf8");
  }
  return { filePath, updated: !dryRun, content: formatted };
}

function mergeCodexTomlFile(filePath, { dryRun = false } = {}) {
  let existing = "";
  if (fs.existsSync(filePath)) {
    existing = fs.readFileSync(filePath, "utf8");
  }

  const block = buildCodexTomlBlock();
  const sectionRegex = /\[mcp_servers\.devops_triage\][\s\S]*?(?=\r?\n\[|$)/;
  let updatedContent;
  if (sectionRegex.test(existing)) {
    updatedContent = existing.replace(sectionRegex, block);
  } else {
    updatedContent = existing.trim() ? `${existing.trim()}\n\n${block}\n` : `${block}\n`;
  }

  if (!dryRun) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, updatedContent, "utf8");
  }
  return { filePath, updated: !dryRun, content: updatedContent };
}

function printInstructions() {
  const jsonSnippet = JSON.stringify(
    { mcpServers: { "devops-triage": buildJsonServerEntry() } },
    null,
    2
  );

  process.stdout.write(`=== devops-triage MCP Setup (Claude Code, OpenAI Codex, Cursor) ===

Server entrypoint: ${SERVER_ENTRY}

1) Claude Code (CLI one-liner):
   claude mcp add --scope user devops-triage -- node "${SERVER_ENTRY}"

   Or project .mcp.json:
${jsonSnippet}

2) OpenAI Codex (CLI one-liner or ~/.codex/config.toml):
   codex mcp add devops-triage -- node "${SERVER_ENTRY}"

   Or add to ~/.codex/config.toml (or .codex/config.toml):
${buildCodexTomlBlock()}

3) Cursor (.cursor/mcp.json or ~/.cursor/mcp.json):
${jsonSnippet}
`);
}

const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run");
const projectIdx = args.indexOf("--project");
const installUser = args.includes("--user");

if (args.includes("--print") || (projectIdx === -1 && !installUser)) {
  printInstructions();
  process.exit(0);
}

const actions = [];

if (projectIdx !== -1) {
  const projectDir = path.resolve(args[projectIdx + 1] || ".");
  actions.push(mergeJsonMcpFile(path.join(projectDir, ".mcp.json"), { dryRun }));
  actions.push(mergeJsonMcpFile(path.join(projectDir, ".cursor", "mcp.json"), { dryRun }));
  actions.push(mergeCodexTomlFile(path.join(projectDir, ".codex", "config.toml"), { dryRun }));
}

if (installUser) {
  const home = os.homedir();
  actions.push(mergeJsonMcpFile(path.join(home, ".cursor", "mcp.json"), { dryRun }));
  actions.push(mergeCodexTomlFile(path.join(home, ".codex", "config.toml"), { dryRun }));
}

for (const act of actions) {
  process.stdout.write(`${act.updated ? "Wrote" : "[Dry-Run] Would write"}: ${act.filePath}\n`);
}
