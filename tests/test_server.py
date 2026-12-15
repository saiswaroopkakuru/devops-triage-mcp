"""End-to-end and unit tests for the devops-triage MCP server (stdlib unittest, no extra deps)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from devops_triage_mcp.catalog import get_tool  # noqa: E402
from devops_triage_mcp.data.catalog_data import TOOL_CATALOG  # noqa: E402
from devops_triage_mcp.installer import install_devops_tool, plan_install  # noqa: E402
from devops_triage_mcp.runner import check_command_policy, inspect_devops_environment  # noqa: E402


class McpClient:
    """Minimal newline-delimited JSON-RPC client talking to the server over stdio."""

    def __init__(self):
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "devops_triage_mcp"],
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        self.next_id = 1

    def _send(self, payload: dict) -> None:
        self.proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def request(self, method: str, params: dict | None = None):
        msg_id = self.next_id
        self.next_id += 1
        self._send({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}})
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError(f"server closed stdout while waiting for {method}")
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("id") != msg_id:
                continue
            if "error" in msg:
                raise RuntimeError(f"{msg['error']['code']}: {msg['error']['message']}")
            return msg["result"]

    def notify(self, method: str, params: dict | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def call_tool_json(self, name: str, args: dict | None = None):
        res = self.request("tools/call", {"name": name, "arguments": args or {}})
        assert res["isError"] is False, f"Expected tool {name} not to fail: {res['content'][0]['text']}"
        return json.loads(res["content"][0]["text"])

    def close(self) -> None:
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            self.proc.kill()
        finally:
            self.proc.stdout.close()


def write(path: str, content: str, newline: str | None = "\n") -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline=newline) as fh:
        fh.write(content)


class ServerTestCase(unittest.TestCase):
    def setUp(self):
        self.client = McpClient()
        self.tmp = tempfile.mkdtemp(prefix="mcp-test-")

    def tearDown(self):
        self.client.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def init(self, version: str = "2024-11-05"):
        return self.client.request("initialize", {"protocolVersion": version})

    def test_handshake_schemas_prompts_resources(self):
        init = self.client.request(
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test-suite", "version": "1.0.0"}},
        )
        self.assertEqual(init["protocolVersion"], "2025-06-18")
        self.assertEqual(init["serverInfo"]["name"], "devops-triage")
        self.client.notify("notifications/initialized")

        tools = self.client.request("tools/list")["tools"]
        self.assertEqual(len(tools), 8)
        for tool in tools:
            # Cursor & Codex enforce <= 60 chars for server_name + tool_name
            self.assertLessEqual(len(f"devops-triage_{tool['name']}"), 60)
            # OpenAI/Codex strict function schema requirements
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertIsInstance(tool["inputSchema"]["properties"], dict)
            self.assertIs(tool["inputSchema"]["additionalProperties"], False)

        self.assertEqual(len(self.client.request("prompts/list")["prompts"]), 4)
        prompt = self.client.request(
            "prompts/get", {"name": "triage-broken-k8s", "arguments": {"namespace": "payments", "resource_or_logs": "pod/payments-api-0"}}
        )
        self.assertIn("payments", prompt["messages"][0]["content"]["text"])

        self.assertEqual(len(self.client.request("resources/list")["resources"]), 3)
        catalog = self.client.request("resources/read", {"uri": "devops://catalog/failure-signatures"})
        self.assertGreaterEqual(len(json.loads(catalog["contents"][0]["text"])), 20)
        tools_resource = self.client.request("resources/read", {"uri": "devops://catalog/tools"})
        self.assertEqual(len(json.loads(tools_resource["contents"][0]["text"])), len(TOOL_CATALOG))

    def test_runner_allows_read_only_and_blocks_unsafe(self):
        self.init()
        git = self.client.call_tool_json("devops_run_command", {"command": "git --version"})
        self.assertTrue(git["execution"]["ok"])
        self.assertRegex(git["execution"]["stdout"], r"(?i)git version")

        mutating = self.client.call_tool_json("devops_run_command", {"command": "kubectl delete pod api-7f98d -n prod", "allowWrite": False})
        self.assertFalse(mutating["execution"]["ok"])
        self.assertTrue(mutating["execution"]["blocked"])

        catastrophic = self.client.call_tool_json("devops_run_command", {"command": "kubectl delete namespace kube-system", "allowWrite": True})
        self.assertTrue(catastrophic["execution"]["blocked"])

        injected = self.client.request("tools/call", {"name": "devops_run_command", "arguments": {"command": "git status; whoami"}})
        self.assertTrue(injected["isError"])
        self.assertRegex(injected["content"][0]["text"], r"(?i)Shell operator")

    def test_cicd_triage(self):
        write(
            os.path.join(self.tmp, ".github", "workflows", "deploy.yml"),
            "name: Production Deploy\non: [push]\njobs:\n  deploy-prod:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: aws-actions/configure-aws-credentials@v4\n        with:\n"
            "          role-to-assume: arn:aws:iam::123456789012:role/deploy\n      - run: kubectl apply -f k8s/\n",
        )
        self.init()
        report = self.client.call_tool_json(
            "triage_cicd",
            {
                "cwd": self.tmp,
                "collectLive": False,
                "logText": "deploy-prod\tConfigure AWS Credentials\t2026-12-14T20:10:02Z ##[error]Could not assume role with OIDC: "
                "Not authorized to perform sts:AssumeRoleWithWebIdentity\nProcess completed with exit code 1.",
            },
        )
        self.assertFalse(report["healthy"])
        self.assertEqual(report["where"]["provider"], "GitHub Actions")
        self.assertEqual(report["where"]["job"], "deploy-prod")
        self.assertEqual(report["where"]["step"], "Configure AWS Credentials")
        self.assertEqual(report["what"]["failureId"], "CICD_OIDC_CLOUD_AUTH_FAIL")
        self.assertEqual(report["what"]["exitCode"], 1)
        self.assertTrue(any("id-token: write" in i["issue"] for i in report["what"]["staticConfigIssues"]))
        self.assertTrue(any("concurrency" in i["issue"] for i in report["what"]["staticConfigIssues"]))
        self.assertGreater(len(report["automation"]["blueprint"]["files"]), 0)

    def test_docker_triage(self):
        write(os.path.join(self.tmp, "entrypoint.sh"), "#!/usr/bin/env bash\r\nexec node server.js\r\n", newline="")
        write(os.path.join(self.tmp, "Dockerfile"), 'FROM node:latest\nWORKDIR /app\nCOPY . .\nENTRYPOINT ["./entrypoint.sh"]\n')
        write(
            os.path.join(self.tmp, "docker-compose.yml"),
            "services:\n  api:\n    build: .\n    environment:\n      DATABASE_URL: postgres://user:pass@localhost:5432/app\n"
            "    depends_on:\n      - db\n  db:\n    image: postgres:16\n",
        )
        self.init()
        report = self.client.call_tool_json(
            "triage_docker",
            {"cwd": self.tmp, "collectLive": False, "logText": "env: 'bash\\r': No such file or directory\nContainer api Exited (127)"},
        )
        self.assertFalse(report["healthy"])
        self.assertEqual(report["what"]["failureId"], "DOCKER_EXIT_127_ENTRYPOINT_OR_CRLF")
        issues = report["what"]["staticConfigIssues"]
        self.assertTrue(any("CRLF" in i["issue"] for i in issues))
        self.assertTrue(any("localhost" in i["issue"] for i in issues))
        self.assertTrue(any(":latest" in i["issue"] for i in issues))
        self.assertEqual(report["automation"]["blueprint"]["template"], "docker-hardening")

    def test_kubernetes_incident_and_automation(self):
        write(
            os.path.join(self.tmp, "k8s", "payments.yaml"),
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: payments-api\nspec:\n  selector:\n    matchLabels:\n"
            "      app: payments-api\n  template:\n    metadata:\n      labels:\n        app: payments-api\n    spec:\n"
            "      containers:\n        - name: payments\n          image: ghcr.io/acme/payments:1.4.2\n          ports:\n"
            "            - containerPort: 8080\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: payments-svc\nspec:\n"
            "  selector:\n    app: payments-wrong-label\n  ports:\n    - port: 80\n      targetPort: 8080\n",
        )
        self.init()
        k8s = self.client.call_tool_json(
            "triage_kubernetes",
            {
                "cwd": self.tmp,
                "namespace": "payments",
                "collectLive": False,
                "logText": "NAME                            READY   STATUS             RESTARTS   AGE\n"
                "payments-api-6b7f8c9d4-x2k9p    0/1     CrashLoopBackOff   6          12m\n\n"
                "Last State:     Terminated\n  Reason:       OOMKilled\n  Exit Code:    137",
            },
        )
        self.assertFalse(k8s["healthy"])
        self.assertEqual(k8s["what"]["failureId"], "K8S_OOM_KILLED")
        self.assertEqual(len(k8s["what"]["brokenPods"]), 1)
        self.assertTrue(any(i["code"] == "K8S_SERVICE_SELECTOR_MISMATCH" for i in k8s["what"]["staticConfigIssues"]))
        self.assertTrue(all("syntheticSignal" not in i for i in k8s["what"]["staticConfigIssues"]))

        # Cross-stack: CI timed out waiting for rollout because K8s had ImagePullBackOff
        incident = self.client.call_tool_json(
            "triage_incident",
            {
                "cwd": self.tmp,
                "namespace": "payments",
                "collectLive": False,
                "symptom": "GitHub Actions deploy timed out",
                "logText": 'error: deployment "payments-api" exceeded its progress deadline\n'
                'Warning  Failed   18s (x4 over 90s)  kubelet  Failed to pull image "ghcr.io/acme/payments:sha-missing": '
                "rpc error: code = NotFound desc = manifest for ghcr.io/acme/payments:sha-missing not found\n"
                "Warning  Failed   18s (x4 over 90s)  kubelet  Error: ImagePullBackOff",
            },
        )
        summary = incident["incidentSummary"]
        self.assertFalse(summary["healthy"])
        self.assertEqual(summary["primaryOriginDomain"], "kubernetes")
        self.assertEqual(summary["whatFailed"]["failureId"], "K8S_IMAGE_PULL_BACKOFF")
        self.assertGreaterEqual(len(summary["causalChain"]), 2)

        auto = self.client.call_tool_json(
            "generate_automation",
            {"template": "k8s-resilience-manifest", "serviceName": "payments-api", "namespace": "payments", "containerPort": 8080, "memoryLimitMi": 1024},
        )
        self.assertIn("--max-old-space-size=768", auto["files"][0]["content"])
        self.assertNotRegex(json.dumps(auto), r"__(SERVICE_NAME|NAMESPACE|CONTAINER_PORT|MEMORY_LIMIT_MI|HEAP_MI|FAILURE_ID)__")

    def test_schema_validation_rejects_unknown_args(self):
        self.init()
        with self.assertRaisesRegex(RuntimeError, "-32602"):
            self.client.request("tools/call", {"name": "generate_automation", "arguments": {"template": "preflight-gate", "bogus": 1}})


class SetupClientsTest(unittest.TestCase):
    def test_writes_claude_cursor_codex_configs(self):
        project = tempfile.mkdtemp(prefix="mcp-install-")
        try:
            cmd = [sys.executable, "-m", "devops_triage_mcp", "setup", "--project", project]
            subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True)
            with open(os.path.join(project, ".mcp.json"), encoding="utf-8") as fh:
                claude = json.load(fh)
            with open(os.path.join(project, ".cursor", "mcp.json"), encoding="utf-8") as fh:
                cursor = json.load(fh)
            with open(os.path.join(project, ".codex", "config.toml"), encoding="utf-8") as fh:
                codex = fh.read()
            for cfg in (claude, cursor):
                entry = cfg["mcpServers"]["devops-triage"]
                self.assertEqual(entry["args"], ["-m", "devops_triage_mcp"])
                self.assertTrue(entry["command"])
            self.assertIn("[mcp_servers.devops_triage]", codex)
            self.assertIn("tool_timeout_sec = 900", codex)

            # Re-running replaces the section instead of duplicating it
            subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True)
            with open(os.path.join(project, ".codex", "config.toml"), encoding="utf-8") as fh:
                self.assertEqual(fh.read().count("[mcp_servers.devops_triage]"), 1)
        finally:
            shutil.rmtree(project, ignore_errors=True)


class PolicyTest(unittest.TestCase):
    def ok(self, binary, args, allow_write=False):
        return check_command_policy(binary, args, allow_write)["allowed"]

    def test_version_checks_allowed(self):
        for binary in ["git", "gh", "glab", "docker", "helm", "terraform"]:
            result = check_command_policy(binary, ["--version"])
            self.assertTrue(result["allowed"], f"{binary} --version should be allowed: {result.get('reason')}")
        self.assertFalse(self.ok("gh", ["run", "rerun", "1"]))

    def test_catalog_linters_secrets_write_gating_streaming(self):
        for tool in TOOL_CATALOG:
            if tool.get("version"):
                self.assertTrue(self.ok(tool["binary"], tool["version"]), f"{tool['binary']} version probe")

        self.assertTrue(self.ok("aws", ["sts", "get-caller-identity"]))
        self.assertTrue(self.ok("aws", ["--region", "us-east-1", "eks", "describe-cluster", "--name", "x"]))
        self.assertTrue(self.ok("az", ["aks", "show", "-g", "rg", "-n", "c"]))
        self.assertTrue(self.ok("hadolint", ["-f", "json", "Dockerfile"]))
        self.assertTrue(self.ok("act", ["--list"]))
        self.assertTrue(self.ok("git", ["--no-pager", "log", "-1"]))
        self.assertTrue(self.ok("docker", ["compose", "-f", "compose.prod.yml", "config"]))
        self.assertTrue(self.ok("docker", ["compose", "-f", "compose.prod.yml", "logs", "--tail", "50"]))
        self.assertFalse(self.ok("docker", ["compose", "-f", "compose.prod.yml", "logs", "-f"]))

        self.assertFalse(self.ok("tflint", ["--fix"]))
        self.assertFalse(self.ok("npm", ["audit", "fix"]))

        self.assertFalse(self.ok("kubectl", ["rollout", "undo", "deployment/api"]))
        self.assertTrue(self.ok("kubectl", ["rollout", "undo", "deployment/api"], True))
        self.assertFalse(self.ok("python", ["-c", "print(1)"], True))
        self.assertFalse(self.ok("curl", ["https://example.com"], True))
        self.assertFalse(self.ok("rm", ["-rf", "/"], True))

        self.assertFalse(self.ok("kubectl", ["config", "view", "--raw"], True))
        self.assertFalse(self.ok("gh", ["auth", "status", "--show-token"]))
        self.assertFalse(self.ok("aws", ["ecr", "get-login-password"], True))
        self.assertFalse(self.ok("gcloud", ["auth", "print-access-token"], True))

        self.assertFalse(self.ok("kubectl", ["logs", "-f", "pod/api"]))
        self.assertFalse(self.ok("kubectl", ["get", "pods", "-w"]))
        self.assertTrue(self.ok("kubectl", ["get", "-f", "deploy.yaml"]))


class EnvAndInstallerTest(unittest.TestCase):
    def test_env_check_covers_catalog(self):
        directory = tempfile.mkdtemp(prefix="devops-env-")
        try:
            write(os.path.join(directory, ".github", "workflows", "ci.yml"), "on: push\n")
            write(os.path.join(directory, "Dockerfile"), "FROM alpine\n")
            write(os.path.join(directory, "main.tf"), "terraform {}\n")
            report = inspect_devops_environment(directory, check_connectivity=False)
            self.assertEqual(len(report["tools"]), len(TOOL_CATALOG))
            self.assertEqual(report["summary"]["checked"], len(TOOL_CATALOG))
            for tool in report["tools"]:
                if not tool["installed"]:
                    self.assertTrue(tool["install"], f"{tool['binary']} missing install hint")
            for signal in ["github", "docker", "terraform"]:
                self.assertIn(signal, report["workspaceSignals"])
            git = next(t for t in report["tools"] if t["binary"] == "git")
            self.assertTrue(git["installed"])
            self.assertRegex(git["summary"], r"(?i)git version")

            scoped = inspect_devops_environment(directory, categories=["lint"], check_connectivity=False)
            self.assertTrue(all(t["category"] == "lint" for t in scoped["tools"]))
        finally:
            shutil.rmtree(directory, ignore_errors=True)

    def test_installer_plans_skips_and_rejects(self):
        self.assertEqual(install_devops_tool("git")["status"], "already-installed")
        unknown = install_devops_tool("rm")
        self.assertFalse(unknown["ok"])
        self.assertRegex(unknown["error"], "not in the DevOps tool catalog")

        # Plans come only from catalog IDs; fake package managers so planning works on any OS.
        bin_dir = tempfile.mkdtemp(prefix="fake-pm-")
        try:
            index = {}
            for name in ("winget", "brew"):
                path = os.path.join(bin_dir, name)
                write(path, "#!/bin/sh\n")
                os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
                index[name] = [path]
            win = plan_install(get_tool("kubectl"), "win32", index)
            self.assertEqual(win["args"][:4], ["install", "--id", "Kubernetes.kubectl", "-e"])
            mac = plan_install(get_tool("docker"), "darwin", index)
            self.assertEqual(mac["args"], ["install", "--cask", "docker"])
            manual = plan_install(get_tool("gradle"), "win32", index)
            self.assertRegex(manual["manual"], r"gradle\.org")
        finally:
            shutil.rmtree(bin_dir, ignore_errors=True)

        # A plan never executes anything
        plan = install_devops_tool("kind")
        self.assertIn(plan["status"], ["plan", "already-installed", "manual-install-required"])
        if plan["status"] == "plan":
            self.assertIn("Kubernetes.kind", plan["command"])


if __name__ == "__main__":
    unittest.main()
