import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SERVER_PATH = path.resolve(__dirname, "..", "src", "index.js");
const INSTALLER_PATH = path.resolve(__dirname, "..", "scripts", "install-clients.js");

class McpTestClient {
  constructor() {
    this.proc = spawn(process.execPath, [SERVER_PATH], {
      stdio: ["pipe", "pipe", "pipe"]
    });
    this.nextId = 1;
    this.pending = new Map();
    this.buffer = "";

    this.proc.stdout.setEncoding("utf8");
    this.proc.stdout.on("data", (chunk) => {
      this.buffer += chunk;
      let idx;
      while ((idx = this.buffer.indexOf("\n")) !== -1) {
        const line = this.buffer.slice(0, idx).trim();
        this.buffer = this.buffer.slice(idx + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        if (msg.id !== undefined && this.pending.has(msg.id)) {
          const { resolve, reject } = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          if (msg.error) {
            reject(new Error(`${msg.error.code}: ${msg.error.message}`));
          } else {
            resolve(msg.result);
          }
        }
      }
    });
  }

  request(method, params = {}) {
    const id = this.nextId++;
    const payload = JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n";
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.proc.stdin.write(payload);
    });
  }

  notify(method, params = {}) {
    this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
  }

  async callToolJson(name, args = {}) {
    const res = await this.request("tools/call", { name, arguments: args });
    assert.equal(res.isError, false, `Expected tool ${name} not to fail: ${res.content?.[0]?.text}`);
    return JSON.parse(res.content[0].text);
  }

  close() {
    this.proc.stdin.end();
    this.proc.kill();
  }
}

test("MCP stdio handshake, schemas (Claude/Codex/Cursor compatibility), prompts & resources", async () => {
  const client = new McpTestClient();
  try {
    const init = await client.request("initialize", {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "test-suite", version: "1.0.0" }
    });
    assert.equal(init.protocolVersion, "2025-06-18");
    assert.equal(init.serverInfo.name, "devops-triage");

    client.notify("notifications/initialized");

    const { tools } = await client.request("tools/list");
    assert.equal(tools.length, 8);

    for (const tool of tools) {
      // Cursor & Codex enforce <= 60 chars for server_name + tool_name
      assert.ok(
        `devops-triage_${tool.name}`.length <= 60,
        `Tool name too long for Cursor/Codex: ${tool.name}`
      );
      // OpenAI/Codex strict function schema requirements
      assert.equal(tool.inputSchema.type, "object");
      assert.ok(tool.inputSchema.properties && typeof tool.inputSchema.properties === "object");
      assert.equal(tool.inputSchema.additionalProperties, false);
    }

    const { prompts } = await client.request("prompts/list");
    assert.equal(prompts.length, 4);
    const promptMsg = await client.request("prompts/get", {
      name: "triage-broken-k8s",
      arguments: { namespace: "payments", resource_or_logs: "pod/payments-api-0" }
    });
    assert.ok(promptMsg.messages[0].content.text.includes("payments"));

    const { resources } = await client.request("resources/list");
    assert.equal(resources.length, 3);
    const catalog = await client.request("resources/read", {
      uri: "devops://catalog/failure-signatures"
    });
    const parsedCatalog = JSON.parse(catalog.contents[0].text);
    assert.ok(parsedCatalog.length >= 20);
  } finally {
    client.close();
  }
});

test("DevOps command runner executes read-only commands and blocks unsafe/injected commands", async () => {
  const client = new McpTestClient();
  try {
    await client.request("initialize", { protocolVersion: "2024-11-05" });

    // 1. Valid read-only git command
    const gitRes = await client.callToolJson("devops_run_command", {
      command: "git --version"
    });
    assert.equal(gitRes.execution.ok, true);
    assert.match(gitRes.execution.stdout, /git version/i);

    // 2. Mutating kubectl command blocked when allowWrite=false
    const blockedMutating = await client.callToolJson("devops_run_command", {
      command: "kubectl delete pod api-7f98d -n prod",
      allowWrite: false
    });
    assert.equal(blockedMutating.execution.ok, false);
    assert.equal(blockedMutating.execution.blocked, true);

    // 3. Catastrophic command blocked even when allowWrite=true
    const blockedCatastrophic = await client.callToolJson("devops_run_command", {
      command: "kubectl delete namespace kube-system",
      allowWrite: true
    });
    assert.equal(blockedCatastrophic.execution.blocked, true);

    // 4. Shell injection rejected
    const shellInjectRes = await client.request("tools/call", {
      name: "devops_run_command",
      arguments: { command: "git status; whoami" }
    });
    assert.equal(shellInjectRes.isError, true);
    assert.match(shellInjectRes.content[0].text, /Shell operator/i);
  } finally {
    client.close();
  }
});

test("CI/CD triage pinpoints workflow job/step, cloud OIDC root cause, static workflow bug, and automation", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-cicd-"));
  const wfDir = path.join(tmpDir, ".github", "workflows");
  fs.mkdirSync(wfDir, { recursive: true });
  fs.writeFileSync(
    path.join(wfDir, "deploy.yml"),
    `name: Production Deploy
on: [push]
jobs:
  deploy-prod:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
      - run: kubectl apply -f k8s/
`,
    "utf8"
  );

  const client = new McpTestClient();
  try {
    await client.request("initialize", { protocolVersion: "2024-11-05" });
    const report = await client.callToolJson("triage_cicd", {
      cwd: tmpDir,
      collectLive: false,
      logText: `deploy-prod\tConfigure AWS Credentials\t2026-12-14T20:10:02Z ##[error]Could not assume role with OIDC: Not authorized to perform sts:AssumeRoleWithWebIdentity
Process completed with exit code 1.`
    });

    assert.equal(report.healthy, false);
    assert.equal(report.where.provider, "GitHub Actions");
    assert.equal(report.where.job, "deploy-prod");
    assert.equal(report.where.step, "Configure AWS Credentials");
    assert.equal(report.what.failureId, "CICD_OIDC_CLOUD_AUTH_FAIL");
    assert.equal(report.what.exitCode, 1);
    assert.ok(report.what.staticConfigIssues.some((i) => i.issue.includes("id-token: write")));
    assert.ok(report.automation.blueprint.files.length > 0);
  } finally {
    client.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Docker triage detects Exit 127 CRLF entrypoint failure, Compose localhost isolation bug, and hardening blueprint", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-docker-"));
  fs.writeFileSync(
    path.join(tmpDir, "entrypoint.sh"),
    "#!/usr/bin/env bash\r\nexec node server.js\r\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(tmpDir, "Dockerfile"),
    `FROM node:latest
WORKDIR /app
COPY . .
ENTRYPOINT ["./entrypoint.sh"]
`,
    "utf8"
  );
  fs.writeFileSync(
    path.join(tmpDir, "docker-compose.yml"),
    `services:
  api:
    build: .
    environment:
      DATABASE_URL: postgres://user:pass@localhost:5432/app
    depends_on:
      - db
  db:
    image: postgres:16
`,
    "utf8"
  );

  const client = new McpTestClient();
  try {
    await client.request("initialize", { protocolVersion: "2024-11-05" });
    const report = await client.callToolJson("triage_docker", {
      cwd: tmpDir,
      collectLive: false,
      logText: "env: 'bash\\r': No such file or directory\nContainer api Exited (127)"
    });

    assert.equal(report.healthy, false);
    assert.equal(report.what.failureId, "DOCKER_EXIT_127_ENTRYPOINT_OR_CRLF");
    assert.ok(report.what.staticConfigIssues.some((i) => i.issue.includes("CRLF")));
    assert.ok(report.what.staticConfigIssues.some((i) => i.issue.includes("localhost")));
    assert.equal(report.automation.blueprint.template, "docker-hardening");
  } finally {
    client.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Kubernetes triage diagnoses OOMKilled + Service selector mismatch and cross-stack incident pinpoints upstream K8s root cause", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-k8s-"));
  fs.mkdirSync(path.join(tmpDir, "k8s"), { recursive: true });
  fs.writeFileSync(
    path.join(tmpDir, "k8s", "payments.yaml"),
    `apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
spec:
  selector:
    matchLabels:
      app: payments-api
  template:
    metadata:
      labels:
        app: payments-api
    spec:
      containers:
        - name: payments
          image: ghcr.io/acme/payments:1.4.2
          ports:
            - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: payments-svc
spec:
  selector:
    app: payments-wrong-label
  ports:
    - port: 80
      targetPort: 8080
`,
    "utf8"
  );

  const client = new McpTestClient();
  try {
    await client.request("initialize", { protocolVersion: "2024-11-05" });

    // 1. Direct Kubernetes triage
    const k8sReport = await client.callToolJson("triage_kubernetes", {
      cwd: tmpDir,
      namespace: "payments",
      collectLive: false,
      logText: `NAME                            READY   STATUS             RESTARTS   AGE
payments-api-6b7f8c9d4-x2k9p    0/1     CrashLoopBackOff   6          12m

Last State:     Terminated
  Reason:       OOMKilled
  Exit Code:    137`
    });

    assert.equal(k8sReport.healthy, false);
    assert.equal(k8sReport.what.failureId, "K8S_OOM_KILLED");
    assert.equal(k8sReport.brokenPods?.length ?? k8sReport.what.brokenPods.length, 1);
    assert.ok(
      k8sReport.what.staticConfigIssues.some((i) => i.code === "K8S_SERVICE_SELECTOR_MISMATCH")
    );

    // 2. Cross-stack incident triage: CI failed waiting for rollout because K8s had ImagePullBackOff
    const incident = await client.callToolJson("triage_incident", {
      cwd: tmpDir,
      namespace: "payments",
      collectLive: false,
      symptom: "GitHub Actions deploy timed out",
      logText: `error: deployment "payments-api" exceeded its progress deadline
Warning  Failed   18s (x4 over 90s)  kubelet  Failed to pull image "ghcr.io/acme/payments:sha-missing": rpc error: code = NotFound desc = manifest for ghcr.io/acme/payments:sha-missing not found
Warning  Failed   18s (x4 over 90s)  kubelet  Error: ImagePullBackOff`
    });

    assert.equal(incident.incidentSummary.healthy, false);
    // True root cause must be ranked as Kubernetes ImagePullBackOff rather than generic CI timeout
    assert.equal(incident.incidentSummary.primaryOriginDomain, "kubernetes");
    assert.equal(incident.incidentSummary.whatFailed.failureId, "K8S_IMAGE_PULL_BACKOFF");
    assert.ok(incident.incidentSummary.causalChain.length >= 2);

    // 3. Automation generator calculates 75% heap cap accurately
    const auto = await client.callToolJson("generate_automation", {
      template: "k8s-resilience-manifest",
      serviceName: "payments-api",
      namespace: "payments",
      containerPort: 8080,
      memoryLimitMi: 1024
    });
    assert.match(auto.files[0].content, /--max-old-space-size=768/);
  } finally {
    client.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Client installer generates valid Claude Code, Cursor, and Codex config files", async () => {
  const tmpProject = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-install-"));
  try {
    await new Promise((resolve, reject) => {
      const p = spawn(process.execPath, [INSTALLER_PATH, "--project", tmpProject], {
        stdio: "ignore"
      });
      p.on("exit", (code) => (code === 0 ? resolve() : reject(new Error(`Exit ${code}`))));
    });

    const claudeJson = JSON.parse(fs.readFileSync(path.join(tmpProject, ".mcp.json"), "utf8"));
    const cursorJson = JSON.parse(
      fs.readFileSync(path.join(tmpProject, ".cursor", "mcp.json"), "utf8")
    );
    const codexToml = fs.readFileSync(path.join(tmpProject, ".codex", "config.toml"), "utf8");

    assert.equal(claudeJson.mcpServers["devops-triage"].command, "node");
    assert.equal(cursorJson.mcpServers["devops-triage"].command, "node");
    assert.match(codexToml, /\[mcp_servers\.devops_triage\]/);
  } finally {
    fs.rmSync(tmpProject, { recursive: true, force: true });
  }
});

test("Read-only policy allows --version health checks for every CLI", async () => {
  const { checkCommandPolicy } = await import("../src/exec/runner.js");
  for (const binary of ["git", "gh", "glab", "docker", "helm", "terraform"]) {
    const result = checkCommandPolicy(binary, ["--version"]);
    assert.equal(result.allowed, true, `${binary} --version should be allowed: ${result.reason}`);
  }
  assert.equal(checkCommandPolicy("gh", ["run", "rerun", "1"]).allowed, false);
});

test("Policy: catalog tools, linters, secret guards, write gating, and non-streaming -f", async () => {
  const { checkCommandPolicy } = await import("../src/exec/runner.js");
  const ok = (bin, args, opts) => checkCommandPolicy(bin, args, opts).allowed;

  // version probes for every catalog CLI
  const { TOOL_CATALOG } = await import("../src/catalog/tools.js");
  for (const tool of TOOL_CATALOG.filter((t) => t.version)) {
    assert.equal(ok(tool.binary, tool.version), true, `${tool.binary} version probe`);
  }

  // read-only diagnostics across the new CLIs
  assert.equal(ok("aws", ["sts", "get-caller-identity"]), true);
  assert.equal(ok("aws", ["--region", "us-east-1", "eks", "describe-cluster", "--name", "x"]), true);
  assert.equal(ok("az", ["aks", "show", "-g", "rg", "-n", "c"]), true);
  assert.equal(ok("hadolint", ["-f", "json", "Dockerfile"]), true);
  assert.equal(ok("act", ["--list"]), true);
  assert.equal(ok("git", ["--no-pager", "log", "-1"]), true);
  assert.equal(ok("docker", ["compose", "-f", "compose.prod.yml", "config"]), true);
  assert.equal(ok("docker", ["compose", "-f", "compose.prod.yml", "logs", "--tail", "50"]), true);
  assert.equal(ok("docker", ["compose", "-f", "compose.prod.yml", "logs", "-f"]), false);

  // blocked args turn read-only tools into writes
  assert.equal(ok("tflint", ["--fix"]), false);
  assert.equal(ok("npm", ["audit", "fix"]), false);

  // allowWrite unlocks remediation CLIs only, never interpreters/utilities
  assert.equal(ok("kubectl", ["rollout", "undo", "deployment/api"]), false);
  assert.equal(ok("kubectl", ["rollout", "undo", "deployment/api"], { allowWrite: true }), true);
  assert.equal(ok("python", ["-c", "print(1)"], { allowWrite: true }), false);
  assert.equal(ok("curl", ["https://example.com"], { allowWrite: true }), false);
  assert.equal(ok("rm", ["-rf", "/"], { allowWrite: true }), false);

  // credentials are never returned, even with allowWrite
  assert.equal(ok("kubectl", ["config", "view", "--raw"], { allowWrite: true }), false);
  assert.equal(ok("gh", ["auth", "status", "--show-token"]), false);
  assert.equal(ok("aws", ["ecr", "get-login-password"], { allowWrite: true }), false);
  assert.equal(ok("gcloud", ["auth", "print-access-token"], { allowWrite: true }), false);

  // streaming still blocked; -f as a file flag is not streaming
  assert.equal(ok("kubectl", ["logs", "-f", "pod/api"]), false);
  assert.equal(ok("kubectl", ["get", "pods", "-w"]), false);
  assert.equal(ok("kubectl", ["get", "-f", "deploy.yaml"]), true);
});

test("Env check covers the whole catalog with install hints and workspace recommendations", async () => {
  const { inspectDevOpsEnvironment } = await import("../src/exec/runner.js");
  const { TOOL_CATALOG } = await import("../src/catalog/tools.js");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "devops-env-"));
  fs.mkdirSync(path.join(dir, ".github", "workflows"), { recursive: true });
  fs.writeFileSync(path.join(dir, ".github", "workflows", "ci.yml"), "on: push\n");
  fs.writeFileSync(path.join(dir, "Dockerfile"), "FROM alpine\n");
  fs.writeFileSync(path.join(dir, "main.tf"), "terraform {}\n");

  const report = await inspectDevOpsEnvironment(dir, { checkConnectivity: false });
  assert.equal(report.tools.length, TOOL_CATALOG.length);
  assert.equal(report.summary.checked, TOOL_CATALOG.length);
  for (const tool of report.tools.filter((t) => !t.installed)) {
    assert.ok(tool.install, `${tool.binary} missing install hint`);
  }
  for (const signal of ["github", "docker", "terraform"]) {
    assert.ok(report.workspaceSignals.includes(signal), `signal ${signal}`);
  }
  const git = report.tools.find((t) => t.binary === "git");
  assert.equal(git.installed, true);
  assert.match(git.summary, /git version/i);

  const scoped = await inspectDevOpsEnvironment(dir, { categories: ["lint"], checkConnectivity: false });
  assert.ok(scoped.tools.every((t) => t.category === "lint"));
  fs.rmSync(dir, { recursive: true, force: true });
});

test("Installer returns a plan without confirm, skips installed tools, rejects unknown names", async () => {
  const { installDevOpsTool, planInstall } = await import("../src/exec/installer.js");
  const { getTool } = await import("../src/catalog/tools.js");

  const git = await installDevOpsTool("git");
  assert.equal(git.status, "already-installed");

  const unknown = await installDevOpsTool("rm");
  assert.equal(unknown.ok, false);
  assert.match(unknown.error, /not in the DevOps tool catalog/);

  // Plans are built only from catalog IDs (no package manager needed to plan for another OS)
  const fakeIndex = new Map([["winget", ["C:/winget.exe"]], ["brew", ["/opt/homebrew/bin/brew"]]]);
  const win = planInstall(getTool("kubectl"), "win32", fakeIndex);
  assert.deepEqual(win.args.slice(0, 4), ["install", "--id", "Kubernetes.kubectl", "-e"]);
  const mac = planInstall(getTool("docker"), "darwin", fakeIndex);
  assert.deepEqual(mac.args, ["install", "--cask", "docker"]);
  const manual = planInstall(getTool("gradle"), "win32", fakeIndex);
  assert.match(manual.manual, /gradle\.org/);

  // A plan never executes anything
  const missing = (await import("../src/catalog/tools.js")).TOOL_CATALOG.find(
    (t) => t.install.winget && t.binary === "kind"
  );
  const plan = await installDevOpsTool(missing.binary);
  assert.ok(["plan", "already-installed", "manual-install-required"].includes(plan.status));
  if (plan.status === "plan") {
    assert.match(plan.command, /Kubernetes\.kind/);
  }
});
