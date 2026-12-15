import { generateAutomationBlueprint } from "../analyzers/automation.js";
import { triageCicd } from "../analyzers/cicd.js";
import { triageDocker } from "../analyzers/docker.js";
import { triageIncident } from "../analyzers/incident.js";
import { triageKubernetes } from "../analyzers/kubernetes.js";
import {
  executeDevOpsCommand,
  inspectDevOpsEnvironment,
  parseCommandString
} from "../exec/runner.js";
import { CATEGORIES, TOOL_CATALOG, installHint } from "../catalog/tools.js";
import { installDevOpsTool } from "../exec/installer.js";
import {
  FAILURE_SIGNATURES,
  extractGenericErrorLines,
  matchFailureSignatures
} from "../signatures/knowledge-base.js";

const COMMAND_PLAYBOOK = {
  cicd: {
    githubActions: [
      "gh run list --limit 10",
      "gh run view <run-id> --log-failed",
      "gh workflow list",
      "gh pr checks"
    ],
    gitlabCi: [
      "glab ci status",
      "glab ci list",
      "glab ci trace <job-id>",
      "glab ci lint"
    ],
    gitAndTerraform: [
      "git status",
      "git log -n 5 --oneline",
      "terraform validate",
      "terraform state list"
    ]
  },
  docker: {
    diagnostics: [
      "docker version",
      "docker info",
      "docker ps -a",
      "docker inspect <container>",
      "docker logs --tail 150 <container>",
      "docker stats --no-stream",
      "docker events --since 30m --until 0s",
      "docker system df",
      "docker compose ps",
      "docker compose logs --tail 150",
      "docker compose config"
    ],
    remediation: [
      "docker restart <container>",
      "docker compose up -d --build",
      "docker buildx build --platform linux/amd64 -t <image> ."
    ]
  },
  kubernetes: {
    clusterAndNodes: [
      "kubectl config current-context",
      "kubectl cluster-info",
      "kubectl get nodes -o wide",
      "kubectl top nodes",
      "kubectl describe node <node>"
    ],
    workloadTriage: [
      "kubectl get pods -n <namespace> -o wide",
      "kubectl describe pod <pod> -n <namespace>",
      "kubectl logs <pod> -n <namespace> --tail=150",
      "kubectl logs <pod> -n <namespace> --previous --tail=150",
      "kubectl get events -n <namespace> --sort-by=.lastTimestamp",
      "kubectl get svc,endpoints,ingress,pvc -n <namespace>",
      "kubectl rollout status deployment/<name> -n <namespace>",
      "kubectl rollout history deployment/<name> -n <namespace>"
    ],
    remediation: [
      "kubectl rollout undo deployment/<name> -n <namespace>",
      "kubectl rollout restart deployment/<name> -n <namespace>",
      "helm history <release> -n <namespace>",
      "helm rollback <release> <revision> -n <namespace>"
    ]
  }
};

export function createRegistry() {
  const tools = [
    {
      name: "devops_env_check",
      description:
        `Check all ${TOOL_CATALOG.length} DevOps CLIs this server knows (source control & CI/CD, containers, Kubernetes & GitOps, IaC, cloud CLIs, security scanners, linters, observability, runtimes/build, utilities): installed or not, version/health, Docker/Kubernetes/GitHub reachability, OS-specific install commands for anything missing, and which missing tools this workspace actually needs based on its CI/CD, Docker, Kubernetes, Terraform, Ansible, and build files.`,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false
      },
      inputSchema: {
        type: "object",
        properties: {
          cwd: {
            type: "string",
            description: "Workspace directory path to inspect (defaults to server working directory)."
          },
          categories: {
            type: "array",
            items: { type: "string", enum: Object.keys(CATEGORIES) },
            description: "Only check these tool categories (default: all)."
          },
          checkConnectivity: {
            type: "boolean",
            description: "Probe Docker daemon, Podman, Kubernetes cluster, and GitHub auth when those CLIs are installed (default true)."
          }
        },
        additionalProperties: false
      },
      handler: async ({ cwd, categories = [], checkConnectivity = true } = {}) =>
        inspectDevOpsEnvironment(cwd || process.cwd(), { categories, checkConnectivity })
    },

    {
      name: "devops_run_command",
      description:
        "Execute an allowlisted DevOps CLI command safely without shell injection (docker, podman, kubectl, helm, argocd, flux, terraform, tofu, aws, az, gcloud, gh, glab, git, linters such as hadolint/actionlint/tflint/kubeconform, scanners such as trivy/checkov, and more; full list in devops://catalog/tools). Defaults to read-only diagnostic mode (allowWrite=false); allowWrite only unlocks remediation-capable CLIs. Credential-printing commands are always blocked. Automatically performs root-cause triage if the command exits non-zero or emits error signatures.",
      annotations: {
        readOnlyHint: false,
        destructiveHint: false
      },
      inputSchema: {
        type: "object",
        properties: {
          command: {
            type: "string",
            description:
              "Single DevOps CLI command to execute (e.g. 'kubectl get pods -n prod', 'docker ps -a', 'gh run list --limit 5'). Shell pipes/chaining are rejected."
          },
          cwd: {
            type: "string",
            description: "Working directory for command execution."
          },
          allowWrite: {
            type: "boolean",
            description:
              "Default false (read-only diagnostics only). Set true only when executing an approved state-modifying remediation command such as rollout undo or docker restart."
          },
          timeoutMs: {
            type: "integer",
            description: "Execution timeout in milliseconds (default 25000)."
          }
        },
        required: ["command"],
        additionalProperties: false
      },
      handler: async ({ command, cwd, allowWrite = false, timeoutMs = 25000 }) => {
        const parsed = parseCommandString(command);
        const execResult = await executeDevOpsCommand(parsed.binary, parsed.args, {
          cwd: cwd || process.cwd(),
          allowWrite,
          timeoutMs
        });

        const combinedOutput = `${execResult.stdout}\n${execResult.stderr}`.trim();
        const matches = !execResult.ok ? matchFailureSignatures(combinedOutput) : [];
        const errorLines = !execResult.ok ? extractGenericErrorLines(combinedOutput, 8) : [];

        return {
          execution: execResult,
          autoTriage: !execResult.ok
            ? {
                detected: matches.length > 0 || errorLines.length > 0,
                where: matches[0]?.layer || `CLI :: ${execResult.binary}`,
                what:
                  matches[0]?.title ||
                  (execResult.blocked
                    ? "Command blocked by read-only safety guardrail"
                    : `Command exited with code ${execResult.exitCode}`),
                rootCause: matches[0]?.rootCause || execResult.stderr || "Non-zero command exit.",
                suggestedFixes:
                  matches[0]?.fixSteps ||
                  (execResult.missingBinary && execResult.installHint
                    ? [`Install ${execResult.binary}: ${execResult.installHint}`]
                    : []),
                automationStrategy: matches[0]?.automation?.strategy || null,
                errorLines
              }
            : null
        };
      }
    },

    {
      name: "devops_install_tool",
      description:
        "Install ONE missing DevOps CLI from the catalog with the OS package manager (winget on Windows, brew on macOS, apt-get/pipx on Linux). Call without confirm first to get the exact install command, show it to the user, and only call again with confirm=true after the user explicitly approves that specific tool. One tool per call. Package IDs come from the built-in catalog only.",
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true
      },
      inputSchema: {
        type: "object",
        properties: {
          binary: {
            type: "string",
            enum: TOOL_CATALOG.map((t) => t.binary),
            description: "Catalog binary name to install (e.g. 'kubectl', 'helm', 'trivy'). See devops_env_check recommendations."
          },
          confirm: {
            type: "boolean",
            description: "Default false: return the install plan only. Set true only after the user approved installing this tool."
          },
          timeoutMs: {
            type: "integer",
            description: "Install timeout in milliseconds (default 600000, clamped to 60000-1800000)."
          }
        },
        required: ["binary"],
        additionalProperties: false
      },
      handler: async ({ binary, confirm = false, timeoutMs = 600000 }) => installDevOpsTool(binary, { confirm, timeoutMs })
    },

    {
      name: "triage_cicd",
      description:
        "Triage broken CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, or failing build/deploy logs). Finds where the triage/failure is happening (workflow, job, step, layer), what failed, the root cause, immediate fixes, and how to automate prevention.",
      annotations: {
        readOnlyHint: true,
        destructiveHint: false
      },
      inputSchema: {
        type: "object",
        properties: {
          cwd: {
            type: "string",
            description: "Repository path containing CI/CD workflow files."
          },
          logText: {
            type: "string",
            description: "Failing CI/CD job output or error log snippet to analyze."
          },
          workflowPath: {
            type: "string",
            description: "Specific workflow YAML or Jenkinsfile path to audit."
          },
          runId: {
            type: "string",
            description: "Optional GitHub Actions run ID to pull failed logs via `gh run view --log-failed`."
          },
          collectLive: {
            type: "boolean",
            description: "Query live CI runs via `gh` CLI when available (default true)."
          }
        },
        additionalProperties: false
      },
      handler: async (args = {}) => triageCicd(args)
    },

    {
      name: "triage_docker",
      description:
        "Triage broken Docker builds, crashed/unhealthy containers (Exit 126/127/137, OOMKilled, CRLF shebangs, port conflicts, arch mismatch), Docker daemon issues, Dockerfiles, and Compose stacks. Returns where it broke, what failed, root cause, fix steps, and hardening automation.",
      annotations: {
        readOnlyHint: true,
        destructiveHint: false
      },
      inputSchema: {
        type: "object",
        properties: {
          cwd: {
            type: "string",
            description: "Directory containing Dockerfile / docker-compose.yml."
          },
          container: {
            type: "string",
            description: "Optional container name or ID to inspect (`docker inspect` + `docker logs`)."
          },
          logText: {
            type: "string",
            description: "Optional `docker build`, `docker run`, or `docker compose` error log output."
          },
          dockerfilePath: {
            type: "string",
            description: "Optional path to a specific Dockerfile to audit."
          },
          composePath: {
            type: "string",
            description: "Optional path to a specific docker-compose YAML file to audit."
          },
          collectLive: {
            type: "boolean",
            description: "Inspect live Docker daemon and containers when available (default true)."
          }
        },
        additionalProperties: false
      },
      handler: async (args = {}) => triageDocker(args)
    },

    {
      name: "triage_kubernetes",
      description:
        "Triage broken Kubernetes clusters, nodes, pods (CrashLoopBackOff, OOMKilled, ImagePullBackOff, Pending, CreateContainerConfigError, probe failures), Services with 0 Endpoints, and K8s YAML manifests. Pinpoints where triage is happening, what failed, root cause, fix steps, and resilience automation.",
      annotations: {
        readOnlyHint: true,
        destructiveHint: false
      },
      inputSchema: {
        type: "object",
        properties: {
          cwd: {
            type: "string",
            description: "Workspace path containing Kubernetes manifests or Helm charts."
          },
          namespace: {
            type: "string",
            description: "Kubernetes namespace to inspect (default 'default'; pass 'all' for all namespaces)."
          },
          resource: {
            type: "string",
            description: "Optional specific resource (e.g. 'pod/api-7d8f9-abc', 'deployment/api', 'svc/api')."
          },
          context: {
            type: "string",
            description: "Optional kubeconfig context name."
          },
          logText: {
            type: "string",
            description: "Optional pasted output from `kubectl get/describe/logs/events`."
          },
          manifestPath: {
            type: "string",
            description: "Optional Kubernetes manifest YAML file path to audit for selector/port/probe/limit issues."
          },
          collectLive: {
            type: "boolean",
            description: "Run live read-only `kubectl` diagnostics when cluster is reachable (default true)."
          }
        },
        additionalProperties: false
      },
      handler: async (args = {}) => triageKubernetes(args)
    },

    {
      name: "triage_incident",
      description:
        "Unified cross-stack DevOps root-cause triage across CI/CD, Docker, and Kubernetes. Correlates failures spanning pipeline -> container image -> cluster rollout, builds the causal chain, identifies the true upstream origin, and provides an end-to-end fix and automation plan.",
      annotations: {
        readOnlyHint: true,
        destructiveHint: false
      },
      inputSchema: {
        type: "object",
        properties: {
          cwd: {
            type: "string",
            description: "Workspace root directory."
          },
          symptom: {
            type: "string",
            description: "Short description of what appears broken (e.g. 'GitHub deploy timed out and pods are crashing')."
          },
          logText: {
            type: "string",
            description: "Combined error logs, command output, or stacktraces from CI/CD, Docker, or Kubernetes."
          },
          namespace: {
            type: "string",
            description: "Target Kubernetes namespace if applicable (default 'default')."
          },
          collectLive: {
            type: "boolean",
            description: "Collect live CLI diagnostics from gh/docker/kubectl when available (default true)."
          }
        },
        additionalProperties: false
      },
      handler: async (args = {}) => triageIncident(args)
    },

    {
      name: "generate_automation",
      description:
        "Generate production-ready DevOps automation files to prevent recurrence and enable self-healing: self-healing CI/CD rollout + auto-rollback workflow, preflight validation script, hardened Kubernetes manifest (probes + heap caps + PDB), hardened Docker Compose config, or cluster triage watchdog.",
      annotations: {
        readOnlyHint: true,
        destructiveHint: false
      },
      inputSchema: {
        type: "object",
        properties: {
          template: {
            type: "string",
            enum: [
              "self-healing-deploy",
              "preflight-gate",
              "k8s-resilience-manifest",
              "docker-hardening",
              "auto-triage-watchdog"
            ],
            description: "Automation blueprint type to generate."
          },
          serviceName: {
            type: "string",
            description: "Workload or service name (default 'app')."
          },
          namespace: {
            type: "string",
            description: "Target Kubernetes namespace (default 'production')."
          },
          containerPort: {
            type: "integer",
            description: "Application listening port inside the container (default 8080)."
          },
          memoryLimitMi: {
            type: "integer",
            description: "Container memory limit in MiB used to calculate safe 75% runtime heap caps (default 512)."
          },
          failureId: {
            type: "string",
            description: "Optional failure signature ID from triage report."
          }
        },
        required: ["template"],
        additionalProperties: false
      },
      handler: async (args = {}) => generateAutomationBlueprint(args)
    }
  ];

  const prompts = [
    {
      name: "triage-broken-cicd",
      description: "Find root cause, failing layer/step, fix, and guardrail automation for a broken CI/CD pipeline.",
      arguments: [
        { name: "log_or_run_id", description: "Failing pipeline log text or GitHub Actions run ID", required: false }
      ],
      getMessages: async ({ log_or_run_id = "" } = {}) => [
        {
          role: "user",
          content: {
            type: "text",
            text: `Use the devops-triage MCP tools (\`devops_env_check\`, \`triage_cicd\`, and \`generate_automation\`) to diagnose our broken CI/CD pipeline.${
              log_or_run_id ? `\n\nInput / Run reference:\n${log_or_run_id}` : ""
            }\n\nReport clearly:\n1. WHERE the triage is happening (provider, workflow file, job, step, architectural layer)\n2. WHAT failed (failure ID, exit code, exact evidence lines)\n3. ROOT CAUSE (why it happened and commands to verify)\n4. HOW TO FIX & AUTOMATE (immediate fix + drop-in CI preflight or self-healing workflow).`
          }
        }
      ]
    },
    {
      name: "triage-broken-docker",
      description: "Diagnose broken Docker builds, crashed containers, daemon errors, or Compose stacks and generate hardening automation.",
      arguments: [
        { name: "target", description: "Container name or Docker error output", required: false }
      ],
      getMessages: async ({ target = "" } = {}) => [
        {
          role: "user",
          content: {
            type: "text",
            text: `Use \`triage_docker\` and \`generate_automation\` (template \`docker-hardening\`) to find why our Docker build or container is broken.${
              target ? `\n\nTarget / Error:\n${target}` : ""
            }\n\nExplain where it failed, what the exit code/error means, the root cause, the exact fix, and how to automate prevention.`
          }
        }
      ]
    },
    {
      name: "triage-broken-k8s",
      description: "Diagnose broken Kubernetes pods, deployments, nodes, or Services and generate self-healing manifests.",
      arguments: [
        { name: "namespace", description: "Kubernetes namespace (default: default)", required: false },
        { name: "resource_or_logs", description: "Pod/Deployment name or kubectl output", required: false }
      ],
      getMessages: async ({ namespace = "default", resource_or_logs = "" } = {}) => [
        {
          role: "user",
          content: {
            type: "text",
            text: `Use \`triage_kubernetes\` in namespace '${namespace}' and \`generate_automation\` to pinpoint the root cause of our Kubernetes issue.${
              resource_or_logs ? `\n\nResource / Logs:\n${resource_or_logs}` : ""
            }\n\nInclude: exact K8s layer where failure occurs, failure classification, root cause, safe remediation commands, and automated rollback/resilience YAML.`
          }
        }
      ]
    },
    {
      name: "full-devops-triage-and-automate",
      description: "End-to-end cross-stack incident triage across CI/CD, Docker, and Kubernetes with automated remediation.",
      arguments: [
        { name: "symptom", description: "Observed failure symptom or pasted logs", required: false }
      ],
      getMessages: async ({ symptom = "" } = {}) => [
        {
          role: "user",
          content: {
            type: "text",
            text: `Run \`devops_env_check\` followed by \`triage_incident\` to correlate failures across CI/CD, Docker, and Kubernetes.${
              symptom ? `\n\nObserved symptom / logs:\n${symptom}` : ""
            }\n\nDeliver:\n1. Causal chain across layers & exact location where triage is happening\n2. Primary root cause vs downstream symptoms\n3. Immediate remediation commands\n4. Automation files from \`generate_automation\` to prevent recurrence.`
          }
        }
      ]
    }
  ];

  const resources = [
    {
      uri: "devops://catalog/tools",
      name: "DevOps CLI Catalog",
      description: "Every DevOps CLI this server checks and can run: category, purpose, version probe, read-only commands, whether allowWrite can unlock remediation, and install commands per OS.",
      mimeType: "application/json",
      read: async () =>
        TOOL_CATALOG.map((tool) => ({
          binary: tool.binary,
          name: tool.name,
          category: CATEGORIES[tool.category],
          purpose: tool.purpose,
          versionCommand: tool.version ? [tool.binary, ...tool.version].join(" ") : null,
          readOnlyCommands: tool.anyArgs
            ? [`${tool.binary} <any args>`]
            : (tool.readOnly || []).map((p) => [tool.binary, ...p].join(" ")),
          blockedArgs: tool.blockedArgs || [],
          remediationWithAllowWrite: Boolean(tool.remediation),
          install: {
            windows: installHint(tool, "win32"),
            macos: installHint(tool, "darwin"),
            linux: installHint(tool, "linux")
          }
        }))
    },
    {
      uri: "devops://catalog/commands",
      name: "DevOps Diagnostic & Remediation Command Playbook",
      description: "Curated read-only triage and rollback commands for CI/CD, Docker, and Kubernetes.",
      mimeType: "application/json",
      read: async () => COMMAND_PLAYBOOK
    },
    {
      uri: "devops://catalog/failure-signatures",
      name: "DevOps Failure Root-Cause & Automation Catalog",
      description: "Built-in signatures mapping CI/CD, Docker, and Kubernetes error patterns to root causes and automation templates.",
      mimeType: "application/json",
      read: async () =>
        FAILURE_SIGNATURES.map(({ patterns, ...rest }) => ({
          ...rest,
          patternCount: patterns.length
        }))
    }
  ];

  return { tools, prompts, resources };
}
