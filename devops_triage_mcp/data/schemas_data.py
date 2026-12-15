"""MCP tool, prompt, and resource definitions (schemas are kept strict for Codex/Cursor).

Generated from the original data tables; edit freely.
"""

TOOL_DEFINITIONS = [
    {
        "name": "devops_env_check",
        "description": "Check all 66 DevOps CLIs this server knows (source control & CI/CD, containers, Kubernetes & GitOps, IaC, cloud CLIs, security scanners, linters, observability, runtimes/build, utilities): installed or not, version/health, Docker/Kubernetes/GitHub reachability, OS-specific install commands for anything missing, and which missing tools this workspace actually needs based on its CI/CD, Docker, Kubernetes, Terraform, Ansible, and build files.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "cwd": {
                    "type": "string",
                    "description": "Workspace directory path to inspect (defaults to server working directory).",
                },
                "categories": {
                    "type": "array",
                    "items": {
                        "type": "string",
                        "enum": [
                            "scm",
                            "containers",
                            "kubernetes",
                            "iac",
                            "cloud",
                            "security",
                            "lint",
                            "observability",
                            "build",
                            "utils",
                        ],
                    },
                    "description": "Only check these tool categories (default: all).",
                },
                "checkConnectivity": {
                    "type": "boolean",
                    "description": "Probe Docker daemon, Podman, Kubernetes cluster, and GitHub auth when those CLIs are installed (default true).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "devops_run_command",
        "description": "Execute an allowlisted DevOps CLI command safely without shell injection (docker, podman, kubectl, helm, argocd, flux, terraform, tofu, aws, az, gcloud, gh, glab, git, linters such as hadolint/actionlint/tflint/kubeconform, scanners such as trivy/checkov, and more; full list in devops://catalog/tools). Defaults to read-only diagnostic mode (allowWrite=false); allowWrite only unlocks remediation-capable CLIs. Credential-printing commands are always blocked. Automatically performs root-cause triage if the command exits non-zero or emits error signatures.",
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Single DevOps CLI command to execute (e.g. 'kubectl get pods -n prod', 'docker ps -a', 'gh run list --limit 5'). Shell pipes/chaining are rejected.",
                },
                "cwd": {"type": "string", "description": "Working directory for command execution."},
                "allowWrite": {
                    "type": "boolean",
                    "description": "Default false (read-only diagnostics only). Set true only when executing an approved state-modifying remediation command such as rollout undo or docker restart.",
                },
                "timeoutMs": {
                    "type": "integer",
                    "description": "Execution timeout in milliseconds (default 25000).",
                },
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "devops_install_tool",
        "description": "Install ONE missing DevOps CLI from the catalog with the OS package manager (winget on Windows, brew on macOS, apt-get/pipx on Linux). Call without confirm first to get the exact install command, show it to the user, and only call again with confirm=true after the user explicitly approves that specific tool. One tool per call. Package IDs come from the built-in catalog only.",
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {
                    "type": "string",
                    "enum": [
                        "git",
                        "gh",
                        "glab",
                        "act",
                        "circleci",
                        "tkn",
                        "docker",
                        "podman",
                        "skopeo",
                        "kubectl",
                        "helm",
                        "helmfile",
                        "kustomize",
                        "minikube",
                        "kind",
                        "k9s",
                        "kubectx",
                        "stern",
                        "argocd",
                        "flux",
                        "istioctl",
                        "skaffold",
                        "terraform",
                        "tofu",
                        "terragrunt",
                        "packer",
                        "pulumi",
                        "ansible",
                        "vault",
                        "consul",
                        "nomad",
                        "aws",
                        "az",
                        "gcloud",
                        "eksctl",
                        "doctl",
                        "trivy",
                        "grype",
                        "syft",
                        "cosign",
                        "gitleaks",
                        "checkov",
                        "kubescape",
                        "hadolint",
                        "shellcheck",
                        "yamllint",
                        "actionlint",
                        "tflint",
                        "kubeconform",
                        "kube-linter",
                        "ansible-lint",
                        "promtool",
                        "node",
                        "npm",
                        "python",
                        "go",
                        "java",
                        "mvn",
                        "gradle",
                        "dotnet",
                        "make",
                        "jq",
                        "yq",
                        "curl",
                        "openssl",
                        "ssh",
                    ],
                    "description": "Catalog binary name to install (e.g. 'kubectl', 'helm', 'trivy'). See devops_env_check recommendations.",
                },
                "confirm": {
                    "type": "boolean",
                    "description": "Default false: return the install plan only. Set true only after the user approved installing this tool.",
                },
                "timeoutMs": {
                    "type": "integer",
                    "description": "Install timeout in milliseconds (default 600000, clamped to 60000-1800000).",
                },
            },
            "required": ["binary"],
            "additionalProperties": False,
        },
    },
    {
        "name": "triage_cicd",
        "description": "Triage broken CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, or failing build/deploy logs). Finds where the triage/failure is happening (workflow, job, step, layer), what failed, the root cause, immediate fixes, and how to automate prevention.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "cwd": {
                    "type": "string",
                    "description": "Repository path containing CI/CD workflow files.",
                },
                "logText": {
                    "type": "string",
                    "description": "Failing CI/CD job output or error log snippet to analyze.",
                },
                "workflowPath": {
                    "type": "string",
                    "description": "Specific workflow YAML or Jenkinsfile path to audit.",
                },
                "runId": {
                    "type": "string",
                    "description": "Optional GitHub Actions run ID to pull failed logs via `gh run view --log-failed`.",
                },
                "collectLive": {
                    "type": "boolean",
                    "description": "Query live CI runs via `gh` CLI when available (default true).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "triage_docker",
        "description": "Triage broken Docker builds, crashed/unhealthy containers (Exit 126/127/137, OOMKilled, CRLF shebangs, port conflicts, arch mismatch), Docker daemon issues, Dockerfiles, and Compose stacks. Returns where it broke, what failed, root cause, fix steps, and hardening automation.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "cwd": {
                    "type": "string",
                    "description": "Directory containing Dockerfile / docker-compose.yml.",
                },
                "container": {
                    "type": "string",
                    "description": "Optional container name or ID to inspect (`docker inspect` + `docker logs`).",
                },
                "logText": {
                    "type": "string",
                    "description": "Optional `docker build`, `docker run`, or `docker compose` error log output.",
                },
                "dockerfilePath": {
                    "type": "string",
                    "description": "Optional path to a specific Dockerfile to audit.",
                },
                "composePath": {
                    "type": "string",
                    "description": "Optional path to a specific docker-compose YAML file to audit.",
                },
                "collectLive": {
                    "type": "boolean",
                    "description": "Inspect live Docker daemon and containers when available (default true).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "triage_kubernetes",
        "description": "Triage broken Kubernetes clusters, nodes, pods (CrashLoopBackOff, OOMKilled, ImagePullBackOff, Pending, CreateContainerConfigError, probe failures), Services with 0 Endpoints, and K8s YAML manifests. Pinpoints where triage is happening, what failed, root cause, fix steps, and resilience automation.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "cwd": {
                    "type": "string",
                    "description": "Workspace path containing Kubernetes manifests or Helm charts.",
                },
                "namespace": {
                    "type": "string",
                    "description": "Kubernetes namespace to inspect (default 'default'; pass 'all' for all namespaces).",
                },
                "resource": {
                    "type": "string",
                    "description": "Optional specific resource (e.g. 'pod/api-7d8f9-abc', 'deployment/api', 'svc/api').",
                },
                "context": {"type": "string", "description": "Optional kubeconfig context name."},
                "logText": {
                    "type": "string",
                    "description": "Optional pasted output from `kubectl get/describe/logs/events`.",
                },
                "manifestPath": {
                    "type": "string",
                    "description": "Optional Kubernetes manifest YAML file path to audit for selector/port/probe/limit issues.",
                },
                "collectLive": {
                    "type": "boolean",
                    "description": "Run live read-only `kubectl` diagnostics when cluster is reachable (default true).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "triage_incident",
        "description": "Unified cross-stack DevOps root-cause triage across CI/CD, Docker, and Kubernetes. Correlates failures spanning pipeline -> container image -> cluster rollout, builds the causal chain, identifies the true upstream origin, and provides an end-to-end fix and automation plan.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "cwd": {"type": "string", "description": "Workspace root directory."},
                "symptom": {
                    "type": "string",
                    "description": "Short description of what appears broken (e.g. 'GitHub deploy timed out and pods are crashing').",
                },
                "logText": {
                    "type": "string",
                    "description": "Combined error logs, command output, or stacktraces from CI/CD, Docker, or Kubernetes.",
                },
                "namespace": {
                    "type": "string",
                    "description": "Target Kubernetes namespace if applicable (default 'default').",
                },
                "collectLive": {
                    "type": "boolean",
                    "description": "Collect live CLI diagnostics from gh/docker/kubectl when available (default true).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "generate_automation",
        "description": "Generate production-ready DevOps automation files to prevent recurrence and enable self-healing: self-healing CI/CD rollout + auto-rollback workflow, preflight validation script, hardened Kubernetes manifest (probes + heap caps + PDB), hardened Docker Compose config, or cluster triage watchdog.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "template": {
                    "type": "string",
                    "enum": [
                        "self-healing-deploy",
                        "preflight-gate",
                        "k8s-resilience-manifest",
                        "docker-hardening",
                        "auto-triage-watchdog",
                    ],
                    "description": "Automation blueprint type to generate.",
                },
                "serviceName": {"type": "string", "description": "Workload or service name (default 'app')."},
                "namespace": {
                    "type": "string",
                    "description": "Target Kubernetes namespace (default 'production').",
                },
                "containerPort": {
                    "type": "integer",
                    "description": "Application listening port inside the container (default 8080).",
                },
                "memoryLimitMi": {
                    "type": "integer",
                    "description": "Container memory limit in MiB used to calculate safe 75% runtime heap caps (default 512).",
                },
                "failureId": {
                    "type": "string",
                    "description": "Optional failure signature ID from triage report.",
                },
            },
            "required": ["template"],
            "additionalProperties": False,
        },
    },
]

PROMPT_DEFINITIONS = [
    {
        "name": "triage-broken-cicd",
        "description": "Find root cause, failing layer/step, fix, and guardrail automation for a broken CI/CD pipeline.",
        "arguments": [
            {
                "name": "log_or_run_id",
                "description": "Failing pipeline log text or GitHub Actions run ID",
                "required": False,
            },
        ],
    },
    {
        "name": "triage-broken-docker",
        "description": "Diagnose broken Docker builds, crashed containers, daemon errors, or Compose stacks and generate hardening automation.",
        "arguments": [
            {
                "name": "target",
                "description": "Container name or Docker error output",
                "required": False,
            },
        ],
    },
    {
        "name": "triage-broken-k8s",
        "description": "Diagnose broken Kubernetes pods, deployments, nodes, or Services and generate self-healing manifests.",
        "arguments": [
            {
                "name": "namespace",
                "description": "Kubernetes namespace (default: default)",
                "required": False,
            },
            {
                "name": "resource_or_logs",
                "description": "Pod/Deployment name or kubectl output",
                "required": False,
            },
        ],
    },
    {
        "name": "full-devops-triage-and-automate",
        "description": "End-to-end cross-stack incident triage across CI/CD, Docker, and Kubernetes with automated remediation.",
        "arguments": [
            {
                "name": "symptom",
                "description": "Observed failure symptom or pasted logs",
                "required": False,
            },
        ],
    },
]

RESOURCE_DEFINITIONS = [
    {
        "uri": "devops://catalog/tools",
        "name": "DevOps CLI Catalog",
        "description": "Every DevOps CLI this server checks and can run: category, purpose, version probe, read-only commands, whether allowWrite can unlock remediation, and install commands per OS.",
        "mimeType": "application/json",
    },
    {
        "uri": "devops://catalog/commands",
        "name": "DevOps Diagnostic & Remediation Command Playbook",
        "description": "Curated read-only triage and rollback commands for CI/CD, Docker, and Kubernetes.",
        "mimeType": "application/json",
    },
    {
        "uri": "devops://catalog/failure-signatures",
        "name": "DevOps Failure Root-Cause & Automation Catalog",
        "description": "Built-in signatures mapping CI/CD, Docker, and Kubernetes error patterns to root causes and automation templates.",
        "mimeType": "application/json",
    },
]
