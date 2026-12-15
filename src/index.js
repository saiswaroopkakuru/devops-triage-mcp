#!/usr/bin/env node
import { McpStdioServer } from "./mcp/server.js";
import { createRegistry } from "./tools/registry.js";

const SERVER_NAME = "devops-triage";
const SERVER_VERSION = "1.1.0";
const SERVER_INSTRUCTIONS =
  "DevOps command runner, cross-stack root-cause triage (CI/CD pipelines, Docker containers/builds, Kubernetes clusters/workloads), and remediation automation generator. Use `triage_incident` for cross-stack failures, `triage_cicd` / `triage_docker` / `triage_kubernetes` for targeted diagnostics, `devops_run_command` for guarded CLI execution, and `generate_automation` for drop-in prevention & self-healing workflows.";

const { tools, prompts, resources } = createRegistry();

if (process.argv.includes("--version") || process.argv.includes("-v")) {
  process.stdout.write(`${SERVER_NAME} v${SERVER_VERSION}\n`);
  process.exit(0);
}

if (process.argv.includes("--self-check")) {
  const summary = {
    server: SERVER_NAME,
    version: SERVER_VERSION,
    nodeVersion: process.version,
    platform: process.platform,
    tools: tools.map((t) => t.name),
    prompts: prompts.map((p) => p.name),
    resources: resources.map((r) => r.uri)
  };
  process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  process.exit(0);
}

const server = new McpStdioServer({
  name: SERVER_NAME,
  version: SERVER_VERSION,
  instructions: SERVER_INSTRUCTIONS,
  tools,
  prompts,
  resources
});

server.start();
