# DevOps Triage & Automation MCP (`devops-triage-mcp`)

Zero-dependency Model Context Protocol (MCP) server for **Claude Code**, **OpenAI Codex**, and **Cursor**.

Provides guarded DevOps CLI execution (`docker`, `kubectl`, `helm`, `gh`, `glab`, `git`, `terraform`), deep root-cause triage across **CI/CD pipelines**, **Docker builds/containers**, and **Kubernetes clusters**, and ready-to-use **self-healing & prevention automation**.

---

## Quick Setup

Requires Node.js 18+. No dependencies to install.

```bash
git clone https://github.com/saiswaroopkakuru/devops-triage-mcp.git
cd devops-triage-mcp
npm test
```

Replace `/absolute/path/to/devops-triage-mcp` below with where you cloned it, or run `npm run setup:print` to print ready-made configs for your machine.

### 1. Claude Code

Run in your terminal:

```bash
claude mcp add --scope user devops-triage -- node "/absolute/path/to/devops-triage-mcp/src/index.js"
```

Or copy `configs/claude-code.mcp.json` to `.mcp.json` in your repository root.

### 2. OpenAI Codex

Run in your terminal:

```bash
codex mcp add devops-triage -- node "/absolute/path/to/devops-triage-mcp/src/index.js"
```

Or merge `configs/codex.config.toml` into `~/.codex/config.toml` (or `.codex/config.toml` in your project):

```toml
[mcp_servers.devops_triage]
command = "node"
args = ["/absolute/path/to/devops-triage-mcp/src/index.js"]
startup_timeout_sec = 15
tool_timeout_sec = 120
```

### 3. Cursor

Copy `configs/cursor.mcp.json` to `.cursor/mcp.json` in your workspace (or `~/.cursor/mcp.json` globally):

```json
{
  "mcpServers": {
    "devops-triage": {
      "command": "node",
      "args": [
        "/absolute/path/to/devops-triage-mcp/src/index.js"
      ]
    }
  }
}
```

### Automatic Project Installer

Write `.mcp.json`, `.cursor/mcp.json`, and `.codex/config.toml` into any repo in one command:

```bash
node "/absolute/path/to/devops-triage-mcp/scripts/install-clients.js" --project /path/to/your/repo
```

---

## MCP Tools Included

| Tool | Purpose |
| --- | --- |
| `devops_env_check` | Checks **66 DevOps CLIs** across 10 categories (see below): installed or not, version/health, Docker daemon / Podman / Kubernetes cluster / GitHub auth reachability, and the exact install command for your OS (`winget` / `brew` / `apt` / `pipx`). Scans the repo (CI/CD, Docker, K8s, Helm, Kustomize, Terraform, Packer, Pulumi, Ansible, Prometheus, build files, shell scripts) and lists which **missing tools this workspace needs**. Optional `categories` filter and `checkConnectivity` switch. |
| `devops_run_command` | Runs any catalog CLI without shell injection. Defaults to read-only diagnostic mode (`allowWrite: false`). `allowWrite` only unlocks remediation-capable CLIs (git, gh, glab, docker, podman, kubectl, helm, terraform, tofu, argocd, flux, aws, az, gcloud, eksctl); interpreters and utilities stay check-only. Destructive flags and credential-printing commands (`kubectl config view --raw`, `gh auth token`, `gcloud auth print-access-token`, ...) are always blocked. Missing CLIs return an install command. Auto-triages any non-zero exit. |
| `devops_install_tool` | Installs **one** missing catalog CLI per call with `winget` (Windows), `brew` (macOS), or `apt-get`/`pipx` (Linux). Without `confirm: true` it only returns the exact command, so each install needs explicit approval. Package IDs come from the catalog only, never from caller input. It verifies the install and makes winget portable tools usable without a restart when possible. |
| `triage_cicd` | Pinpoints **where** a broken CI/CD run failed (provider, workflow file, job, step, layer), **what** failed, **root cause** (OIDC auth, missing secret, lockfile drift, registry rate limit, runner OOM/ENOSPC, K8s rollout timeout, Terraform lock), and **how to automate**. |
| `triage_docker` | Diagnoses broken Docker builds & containers (`Exit 137` OOMKilled, `Exit 127` missing binary / Windows CRLF shebang, `Exit 126` permissions, port conflicts, `exec format error` arm64/amd64, `localhost` container isolation, daemon down) + audits `Dockerfile` and `docker-compose.yml`. |
| `triage_kubernetes` | Diagnoses broken Kubernetes clusters & workloads (`CrashLoopBackOff` with `--previous` logs, `OOMKilled`, `ImagePullBackOff`, `Pending` resources/taints/PVCs, `CreateContainerConfigError`, probe failures, `0 Endpoints` Service selector/port mismatches, Node `DiskPressure`/`NotReady`). |
| `triage_incident` | Cross-stack incident correlator spanning **CI/CD -> Docker -> Kubernetes** to distinguish upstream root causes from downstream cascade symptoms. |
| `generate_automation` | Generates drop-in automation artifacts: `self-healing-deploy` (auto-triage bundle + `kubectl rollout undo`), `preflight-gate`, `k8s-resilience-manifest` (probes + 75% heap cap + PDB), `docker-hardening`, and `auto-triage-watchdog`. |

## DevOps CLIs Checked

| Category | CLIs |
| --- | --- |
| Source control & CI/CD | git, gh, glab, act, circleci, tkn |
| Containers | docker, podman, skopeo |
| Kubernetes & GitOps | kubectl, helm, helmfile, kustomize, minikube, kind, k9s, kubectx, stern, argocd, flux, istioctl, skaffold |
| Infrastructure as Code | terraform, tofu, terragrunt, packer, pulumi, ansible, vault, consul, nomad |
| Cloud CLIs | aws, az, gcloud, eksctl, doctl |
| Security & supply chain | trivy, grype, syft, cosign, gitleaks, checkov, kubescape |
| Linters & validators | hadolint, shellcheck, yamllint, actionlint, tflint, kubeconform, kube-linter, ansible-lint |
| Observability | promtool |
| Runtimes & build | node, npm, python, go, java, mvn, gradle, dotnet, make |
| Utilities | jq, yq, curl, openssl, ssh |

Add a tool by adding one entry to `src/catalog/tools.js`. That single entry drives the env check, the run-command allowlist and read-only policy, workspace recommendations, and install hints.

On Windows, `.cmd` shims (`az`, `gcloud`, `npm`) are run through `cmd.exe` with strict argument checks. Binaries are resolved only from absolute `PATH` entries, so an executable planted in the analyzed repo is never run.

## MCP Prompts & Resources

- **Prompts**: `triage-broken-cicd`, `triage-broken-docker`, `triage-broken-k8s`, `full-devops-triage-and-automate`
- **Resources**:
  - `devops://catalog/tools` — Every supported CLI: purpose, version probe, read-only commands, remediation flag, install commands per OS
  - `devops://catalog/commands` — Diagnostic & rollback CLI command reference
  - `devops://catalog/failure-signatures` — Root-cause failure signatures & automation mappings

## Verification

```bash
npm test
npm run self-check
```

## License

MIT, see [LICENSE](LICENSE).
