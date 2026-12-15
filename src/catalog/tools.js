/**
 * Single source of truth for every DevOps CLI this server knows about.
 *
 * Each entry drives three things:
 *  - `devops_env_check`: presence (PATH lookup), version/health probe, install hints.
 *  - `devops_run_command`: the binary allowlist and its read-only command policy.
 *  - workspace recommendations: `recommendFor` lists asset buckets that make the tool relevant.
 *
 * Policy fields:
 *  - version:     exact argv that prints the version (always allowed). null = presence check only.
 *  - readOnly:    subcommand prefixes allowed without allowWrite.
 *  - anyArgs:     tool is a pure analyzer/linter; any args are read-only unless they hit blockedArgs.
 *  - blockedArgs: args that make an otherwise read-only call write files or leak data.
 *  - globalFlags: leading flags that consume the next token (`kubectl -n prod get pods`).
 *  - remediation: allowWrite=true may unlock state-changing calls (rollout undo, restart...).
 *                 Without it the tool is check/read-only even with allowWrite, so interpreters
 *                 and utilities (python, node, curl, make) can never become arbitrary-code runners.
 */

export const CATEGORIES = {
  scm: "Source control & CI/CD",
  containers: "Containers",
  kubernetes: "Kubernetes & GitOps",
  iac: "Infrastructure as Code",
  cloud: "Cloud CLIs",
  security: "Security & supply chain",
  lint: "Linters & validators",
  observability: "Observability",
  build: "Runtimes & build tools",
  utils: "Utilities"
};

export const TOOL_CATALOG = [
  // ── Source control & CI/CD ───────────────────────────────────────────────
  {
    binary: "git",
    remediation: true,
    name: "Git",
    category: "scm",
    version: ["--version"],
    purpose: "Version control; diff/blame/log for regression triage.",
    readOnly: [
      ["version"], ["status"], ["log"], ["diff"], ["show"], ["branch"], ["tag"], ["rev-parse"],
      ["describe"], ["remote", "-v"], ["remote", "show"], ["ls-files"], ["blame"], ["shortlog"],
      ["config", "--list"], ["config", "--get"], ["lfs", "version"]
    ],
    globalFlags: ["-C", "-c", "--git-dir", "--work-tree"],
    recommendFor: ["*"],
    install: { winget: "Git.Git", brew: "git", linux: "sudo apt-get install -y git", docs: "https://git-scm.com/downloads" }
  },
  {
    binary: "gh",
    remediation: true,
    name: "GitHub CLI",
    category: "scm",
    version: ["--version"],
    purpose: "GitHub Actions runs, failed-job logs, PR checks.",
    readOnly: [
      ["version"], ["auth", "status"], ["status"], ["run", "list"], ["run", "view"], ["workflow", "list"],
      ["workflow", "view"], ["pr", "list"], ["pr", "view"], ["pr", "status"], ["pr", "checks"],
      ["pr", "diff"], ["issue", "list"], ["issue", "view"], ["repo", "view"], ["release", "list"],
      ["release", "view"], ["cache", "list"], ["secret", "list"], ["variable", "list"]
    ],
    globalFlags: ["-R", "--repo"],
    recommendFor: ["github"],
    install: { winget: "GitHub.cli", brew: "gh", linux: "sudo apt-get install -y gh", docs: "https://cli.github.com" }
  },
  {
    binary: "glab",
    remediation: true,
    name: "GitLab CLI",
    category: "scm",
    version: ["--version"],
    purpose: "GitLab CI pipelines, job traces, MR status.",
    readOnly: [
      ["version"], ["auth", "status"], ["ci", "status"], ["ci", "list"], ["ci", "view"], ["ci", "get"],
      ["ci", "trace"], ["ci", "lint"], ["mr", "list"], ["mr", "view"]
    ],
    globalFlags: ["-R", "--repo"],
    recommendFor: ["gitlab"],
    install: { winget: "GLab.GLab", brew: "glab", docs: "https://gitlab.com/gitlab-org/cli" }
  },
  {
    binary: "act",
    name: "act (run GitHub Actions locally)",
    category: "scm",
    version: ["--version"],
    purpose: "Reproduce GitHub Actions jobs locally.",
    readOnly: [["--list"], ["-l"]],
    recommendFor: ["github"],
    install: { winget: "nektos.act", brew: "act", docs: "https://nektosact.com" }
  },
  {
    binary: "circleci",
    name: "CircleCI CLI",
    category: "scm",
    version: ["version"],
    purpose: "Validate CircleCI config.",
    readOnly: [["config", "validate"], ["config", "process"]],
    recommendFor: ["circleci"],
    install: { winget: "CircleCI.CLI", brew: "circleci", docs: "https://circleci.com/docs/local-cli/" }
  },
  {
    binary: "tkn",
    name: "Tekton CLI",
    category: "scm",
    version: ["version"],
    purpose: "Tekton PipelineRun/TaskRun status and logs.",
    readOnly: [
      ["pipelinerun", "list"], ["pipelinerun", "describe"], ["pipelinerun", "logs"],
      ["taskrun", "list"], ["taskrun", "describe"], ["taskrun", "logs"], ["pipeline", "list"]
    ],
    install: { brew: "tektoncd-cli", docs: "https://tekton.dev/docs/cli/" }
  },

  // ── Containers ───────────────────────────────────────────────────────────
  {
    binary: "docker",
    remediation: true,
    name: "Docker",
    category: "containers",
    version: ["--version"],
    purpose: "Container builds, runtime state, logs, Compose stacks.",
    readOnly: [
      ["version"], ["info"], ["ps"], ["images"], ["image", "ls"], ["image", "inspect"], ["image", "history"],
      ["inspect"], ["logs"], ["port"], ["top"], ["diff"], ["stats", "--no-stream"], ["network", "ls"],
      ["network", "inspect"], ["volume", "ls"], ["volume", "inspect"], ["system", "df"], ["system", "info"],
      ["context", "ls"], ["context", "show"], ["compose", "ps"], ["compose", "logs"], ["compose", "config"],
      ["compose", "ls"], ["compose", "images"], ["compose", "top"], ["compose", "version"], ["events"],
      ["buildx", "ls"], ["buildx", "version"], ["manifest", "inspect"]
    ],
    globalFlags: ["-H", "--host", "-c", "--context", "--config", "-l", "--log-level"],
    recommendFor: ["docker"],
    install: { winget: "Docker.DockerDesktop", brew: "--cask docker", linux: "curl -fsSL https://get.docker.com | sh", docs: "https://docs.docker.com/get-docker/" }
  },
  {
    binary: "podman",
    remediation: true,
    name: "Podman",
    category: "containers",
    version: ["--version"],
    purpose: "Daemonless Docker-compatible container engine.",
    readOnly: [
      ["version"], ["info"], ["ps"], ["images"], ["inspect"], ["logs"], ["port"], ["top"],
      ["pod", "ps"], ["pod", "inspect"], ["network", "ls"], ["volume", "ls"], ["system", "df"],
      ["machine", "list"], ["machine", "inspect"]
    ],
    globalFlags: ["--connection", "--url", "--log-level"],
    install: { winget: "RedHat.Podman", brew: "podman", linux: "sudo apt-get install -y podman", docs: "https://podman.io/docs/installation" }
  },
  {
    binary: "skopeo",
    name: "Skopeo",
    category: "containers",
    version: ["--version"],
    purpose: "Inspect remote images and tags without pulling.",
    readOnly: [["inspect"], ["list-tags"]],
    install: { brew: "skopeo", linux: "sudo apt-get install -y skopeo", docs: "https://github.com/containers/skopeo/blob/main/install.md" }
  },

  // ── Kubernetes & GitOps ──────────────────────────────────────────────────
  {
    binary: "kubectl",
    remediation: true,
    name: "kubectl",
    category: "kubernetes",
    version: ["version", "--client"],
    purpose: "Cluster, workload, event, and log diagnostics.",
    readOnly: [
      ["version"], ["cluster-info"], ["get"], ["describe"], ["logs"], ["events"], ["top"], ["api-resources"],
      ["api-versions"], ["explain"], ["diff"], ["auth", "can-i"], ["auth", "whoami"], ["config", "view"],
      ["config", "current-context"], ["config", "get-contexts"], ["config", "get-clusters"],
      ["rollout", "status"], ["rollout", "history"]
    ],
    globalFlags: [
      "-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-s", "--server", "--request-timeout"
    ],
    recommendFor: ["kubernetes"],
    install: { winget: "Kubernetes.kubectl", brew: "kubernetes-cli", docs: "https://kubernetes.io/docs/tasks/tools/" }
  },
  {
    binary: "helm",
    remediation: true,
    name: "Helm",
    category: "kubernetes",
    version: ["version", "--short"],
    purpose: "Chart releases, rendered manifests, release history.",
    readOnly: [
      ["version"], ["--version"], ["env"], ["list"], ["ls"], ["status"], ["history"], ["get"], ["show"],
      ["inspect"], ["template"], ["lint"], ["search"], ["dependency", "list"]
    ],
    globalFlags: [
      "-n", "--namespace", "--kube-context", "--kubeconfig", "--registry-config", "--repository-cache", "--repository-config"
    ],
    recommendFor: ["helm"],
    install: { winget: "Helm.Helm", brew: "helm", docs: "https://helm.sh/docs/intro/install/" }
  },
  {
    binary: "helmfile",
    name: "Helmfile",
    category: "kubernetes",
    version: ["--version"],
    purpose: "Declarative multi-release Helm deployments.",
    readOnly: [["version"], ["lint"], ["list"], ["template"]],
    recommendFor: ["helmfile"],
    install: { brew: "helmfile", docs: "https://helmfile.readthedocs.io/en/latest/#installation" }
  },
  {
    binary: "kustomize",
    name: "Kustomize",
    category: "kubernetes",
    version: ["version"],
    purpose: "Render kustomize overlays to catch patch/selector errors.",
    readOnly: [["build"], ["cfg", "tree"]],
    blockedArgs: ["--enable-exec", "--enable-alpha-plugins", "-o", "--output"],
    recommendFor: ["kustomize"],
    install: { winget: "Kubernetes.kustomize", brew: "kustomize", docs: "https://kubectl.docs.kubernetes.io/installation/kustomize/" }
  },
  {
    binary: "minikube",
    name: "minikube",
    category: "kubernetes",
    version: ["version"],
    purpose: "Local cluster status.",
    readOnly: [["status"], ["profile", "list"], ["ip"], ["service", "list"], ["addons", "list"], ["logs"]],
    install: { winget: "Kubernetes.minikube", brew: "minikube", docs: "https://minikube.sigs.k8s.io/docs/start/" }
  },
  {
    binary: "kind",
    name: "kind",
    category: "kubernetes",
    version: ["version"],
    purpose: "Kubernetes-in-Docker clusters for CI.",
    readOnly: [["get", "clusters"], ["get", "nodes"]],
    install: { winget: "Kubernetes.kind", brew: "kind", docs: "https://kind.sigs.k8s.io/docs/user/quick-start/#installation" }
  },
  {
    binary: "k9s",
    name: "k9s",
    category: "kubernetes",
    version: ["version", "--short"],
    purpose: "Interactive cluster TUI (run it yourself; not via MCP).",
    install: { winget: "Derailed.k9s", brew: "k9s", docs: "https://k9scli.io/topics/install/" }
  },
  {
    binary: "kubectx",
    name: "kubectx / kubens",
    category: "kubernetes",
    version: null,
    purpose: "Fast context/namespace switching (interactive).",
    install: { winget: "ahmetb.kubectx", brew: "kubectx", docs: "https://github.com/ahmetb/kubectx#installation" }
  },
  {
    binary: "stern",
    name: "stern",
    category: "kubernetes",
    version: ["--version"],
    purpose: "Multi-pod log tailing (streams; run it yourself).",
    install: { winget: "stern.stern", brew: "stern", docs: "https://github.com/stern/stern#installation" }
  },
  {
    binary: "argocd",
    remediation: true,
    name: "Argo CD CLI",
    category: "kubernetes",
    version: ["version", "--client"],
    purpose: "GitOps app sync/health status, diffs, history.",
    readOnly: [
      ["version"], ["app", "list"], ["app", "get"], ["app", "diff"], ["app", "history"], ["app", "resources"],
      ["app", "manifests"], ["app", "logs"], ["proj", "list"], ["cluster", "list"], ["repo", "list"],
      ["account", "get-user-info"]
    ],
    recommendFor: ["argocd"],
    install: { winget: "argoproj.argocd", brew: "argocd", docs: "https://argo-cd.readthedocs.io/en/stable/cli_installation/" }
  },
  {
    binary: "flux",
    remediation: true,
    name: "Flux CLI",
    category: "kubernetes",
    version: ["version", "--client"],
    purpose: "Flux GitOps reconciliation status and events.",
    readOnly: [["version"], ["check"], ["get"], ["tree"], ["stats"], ["events"], ["logs"], ["diff"]],
    recommendFor: ["flux"],
    install: { winget: "FluxCD.Flux", brew: "fluxcd/tap/flux", docs: "https://fluxcd.io/flux/installation/" }
  },
  {
    binary: "istioctl",
    name: "istioctl",
    category: "kubernetes",
    version: ["version", "--remote=false"],
    purpose: "Service-mesh config analysis and proxy status.",
    readOnly: [["version"], ["analyze"], ["proxy-status"], ["proxy-config"], ["x", "precheck"]],
    install: { winget: "Istio.Istio", brew: "istioctl", docs: "https://istio.io/latest/docs/setup/getting-started/#download" }
  },
  {
    binary: "skaffold",
    name: "Skaffold",
    category: "kubernetes",
    version: ["version"],
    purpose: "Inner-loop build/deploy pipelines.",
    readOnly: [["diagnose"]],
    recommendFor: ["skaffold"],
    install: { winget: "Google.ContainerTools.Skaffold", brew: "skaffold", docs: "https://skaffold.dev/docs/install/" }
  },

  // ── Infrastructure as Code ───────────────────────────────────────────────
  {
    binary: "terraform",
    remediation: true,
    name: "Terraform",
    category: "iac",
    version: ["version"],
    purpose: "Validate configs, inspect state and providers.",
    readOnly: [
      ["version"], ["--version"], ["validate"], ["show"], ["providers"], ["output"], ["state", "list"],
      ["state", "show"], ["fmt", "-check"], ["workspace", "list"], ["workspace", "show"]
    ],
    recommendFor: ["terraform"],
    install: { winget: "Hashicorp.Terraform", brew: "hashicorp/tap/terraform", docs: "https://developer.hashicorp.com/terraform/install" }
  },
  {
    binary: "tofu",
    remediation: true,
    name: "OpenTofu",
    category: "iac",
    version: ["version"],
    purpose: "Open-source Terraform fork.",
    readOnly: [
      ["version"], ["validate"], ["show"], ["providers"], ["output"], ["state", "list"], ["state", "show"],
      ["fmt", "-check"], ["workspace", "list"], ["workspace", "show"]
    ],
    install: { winget: "OpenTofu.Tofu", brew: "opentofu", docs: "https://opentofu.org/docs/intro/install/" }
  },
  {
    binary: "terragrunt",
    name: "Terragrunt",
    category: "iac",
    version: ["--version"],
    purpose: "Terraform wrapper for multi-module stacks.",
    recommendFor: ["terragrunt"],
    install: { winget: "Gruntwork.Terragrunt", brew: "terragrunt", docs: "https://terragrunt.gruntwork.io/docs/getting-started/install/" }
  },
  {
    binary: "packer",
    name: "Packer",
    category: "iac",
    version: ["version"],
    purpose: "Machine image templates.",
    readOnly: [["validate"], ["inspect"], ["fmt", "-check"]],
    recommendFor: ["packer"],
    install: { winget: "Hashicorp.Packer", brew: "hashicorp/tap/packer", docs: "https://developer.hashicorp.com/packer/install" }
  },
  {
    binary: "pulumi",
    name: "Pulumi",
    category: "iac",
    version: ["version"],
    purpose: "IaC in general-purpose languages.",
    readOnly: [["whoami"], ["stack", "ls"]],
    recommendFor: ["pulumi"],
    install: { winget: "Pulumi.Pulumi", brew: "pulumi/tap/pulumi", docs: "https://www.pulumi.com/docs/install/" }
  },
  {
    binary: "ansible",
    name: "Ansible",
    category: "iac",
    version: ["--version"],
    purpose: "Configuration management (Linux/macOS/WSL control node).",
    recommendFor: ["ansible"],
    install: { brew: "ansible", linux: "pipx install --include-deps ansible", docs: "https://docs.ansible.com/ansible/latest/installation_guide/" }
  },
  {
    binary: "vault",
    name: "HashiCorp Vault",
    category: "iac",
    version: ["version"],
    purpose: "Secrets backend health (never reads secret values here).",
    readOnly: [["status"], ["secrets", "list"], ["auth", "list"], ["policy", "list"]],
    install: { winget: "Hashicorp.Vault", brew: "hashicorp/tap/vault", docs: "https://developer.hashicorp.com/vault/install" }
  },
  {
    binary: "consul",
    name: "HashiCorp Consul",
    category: "iac",
    version: ["version"],
    purpose: "Service catalog and cluster membership.",
    readOnly: [["members"], ["catalog", "services"], ["catalog", "nodes"]],
    install: { winget: "Hashicorp.Consul", brew: "hashicorp/tap/consul", docs: "https://developer.hashicorp.com/consul/install" }
  },
  {
    binary: "nomad",
    name: "HashiCorp Nomad",
    category: "iac",
    version: ["version"],
    purpose: "Workload scheduler status.",
    readOnly: [["status"], ["node", "status"], ["job", "status"], ["alloc", "status"]],
    install: { winget: "Hashicorp.Nomad", brew: "hashicorp/tap/nomad", docs: "https://developer.hashicorp.com/nomad/install" }
  },

  // ── Cloud CLIs ───────────────────────────────────────────────────────────
  {
    binary: "aws",
    remediation: true,
    name: "AWS CLI",
    category: "cloud",
    version: ["--version"],
    purpose: "Identity, EKS/ECR/ECS, CloudFormation, and CloudWatch Logs diagnostics.",
    readOnly: [
      ["sts", "get-caller-identity"], ["configure", "list"], ["configure", "list-profiles"],
      ["eks", "list-clusters"], ["eks", "describe-cluster"], ["eks", "list-nodegroups"], ["eks", "describe-nodegroup"],
      ["ecr", "describe-repositories"], ["ecr", "describe-images"], ["ecs", "list-clusters"], ["ecs", "list-services"],
      ["ecs", "describe-services"], ["ecs", "describe-tasks"], ["cloudformation", "describe-stacks"],
      ["cloudformation", "describe-stack-events"], ["logs", "describe-log-groups"], ["logs", "filter-log-events"],
      ["ec2", "describe-instances"], ["elbv2", "describe-target-health"], ["codebuild", "batch-get-builds"],
      ["codepipeline", "get-pipeline-state"], ["s3", "ls"]
    ],
    globalFlags: ["--region", "--profile", "--output", "--query", "--endpoint-url", "--color"],
    recommendFor: ["aws"],
    install: { winget: "Amazon.AWSCLI", brew: "awscli", docs: "https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html" }
  },
  {
    binary: "az",
    remediation: true,
    name: "Azure CLI",
    category: "cloud",
    version: ["--version"],
    purpose: "Account, AKS, ACR, App Service, Container Apps diagnostics.",
    readOnly: [
      ["account", "show"], ["account", "list"], ["aks", "list"], ["aks", "show"], ["acr", "list"],
      ["acr", "repository", "list"], ["group", "list"], ["webapp", "list"], ["webapp", "show"],
      ["containerapp", "list"], ["containerapp", "show"], ["monitor", "activity-log", "list"],
      ["pipelines", "runs", "list"], ["pipelines", "runs", "show"]
    ],
    recommendFor: ["azure"],
    install: { winget: "Microsoft.AzureCLI", brew: "azure-cli", docs: "https://learn.microsoft.com/cli/azure/install-azure-cli" }
  },
  {
    binary: "gcloud",
    remediation: true,
    name: "Google Cloud CLI",
    category: "cloud",
    version: ["--version"],
    purpose: "Project, GKE, Cloud Run, Cloud Build, Artifact Registry diagnostics.",
    readOnly: [
      ["version"], ["config", "list"], ["auth", "list"], ["projects", "list"], ["container", "clusters", "list"],
      ["container", "clusters", "describe"], ["run", "services", "list"], ["run", "services", "describe"],
      ["builds", "list"], ["builds", "describe"], ["builds", "log"], ["artifacts", "repositories", "list"],
      ["logging", "read"], ["compute", "instances", "list"]
    ],
    globalFlags: ["--project", "--account", "--configuration", "--format", "--verbosity"],
    recommendFor: ["gcp"],
    install: { winget: "Google.CloudSDK", brew: "--cask gcloud-cli", docs: "https://cloud.google.com/sdk/docs/install" }
  },
  {
    binary: "eksctl",
    remediation: true,
    name: "eksctl",
    category: "cloud",
    version: ["version"],
    purpose: "EKS cluster and nodegroup inspection.",
    readOnly: [["get"], ["info"]],
    globalFlags: ["--region", "--profile"],
    install: { winget: "eksctl.eksctl", brew: "eksctl", docs: "https://eksctl.io/installation/" }
  },
  {
    binary: "doctl",
    name: "DigitalOcean CLI",
    category: "cloud",
    version: ["version"],
    purpose: "DigitalOcean account and DOKS inspection.",
    readOnly: [["account", "get"], ["kubernetes", "cluster", "list"], ["apps", "list"]],
    install: { winget: "DigitalOcean.Doctl", brew: "doctl", docs: "https://docs.digitalocean.com/reference/doctl/how-to/install/" }
  },

  // ── Security & supply chain ──────────────────────────────────────────────
  {
    binary: "trivy",
    name: "Trivy",
    category: "security",
    version: ["--version"],
    purpose: "Scan images, filesystems, IaC, and clusters for CVEs/misconfig.",
    readOnly: [["version"], ["image"], ["fs"], ["config"], ["repo"], ["k8s"], ["sbom"]],
    blockedArgs: ["-o", "--output"],
    recommendFor: ["docker", "kubernetes", "terraform"],
    install: { winget: "AquaSecurity.Trivy", brew: "trivy", docs: "https://trivy.dev/latest/getting-started/installation/" }
  },
  {
    binary: "grype",
    name: "Grype",
    category: "security",
    version: ["version"],
    purpose: "Image/SBOM vulnerability scanner.",
    anyArgs: true,
    blockedArgs: ["--file", "db"],
    install: { winget: "Anchore.Grype", brew: "grype", docs: "https://github.com/anchore/grype#installation" }
  },
  {
    binary: "syft",
    name: "Syft",
    category: "security",
    version: ["version"],
    purpose: "SBOM generation.",
    install: { winget: "Anchore.Syft", brew: "syft", docs: "https://github.com/anchore/syft#installation" }
  },
  {
    binary: "cosign",
    name: "Cosign",
    category: "security",
    version: ["version"],
    purpose: "Verify image signatures and attestations.",
    readOnly: [["verify"], ["verify-attestation"], ["tree"], ["triangulate"]],
    install: { winget: "Sigstore.Cosign", brew: "cosign", docs: "https://docs.sigstore.dev/cosign/system_config/installation/" }
  },
  {
    binary: "gitleaks",
    name: "Gitleaks",
    category: "security",
    version: ["version"],
    purpose: "Secret scanning (run locally; findings contain secrets).",
    install: { winget: "Gitleaks.Gitleaks", brew: "gitleaks", docs: "https://github.com/gitleaks/gitleaks#installing" }
  },
  {
    binary: "checkov",
    name: "Checkov",
    category: "security",
    version: ["--version"],
    purpose: "IaC / Dockerfile / K8s / CI policy scanning.",
    anyArgs: true,
    blockedArgs: ["--output-file-path", "--create-config", "--download-external-modules", "--repo-id", "--bc-api-key"],
    recommendFor: ["terraform", "kubernetes", "docker"],
    install: { brew: "checkov", linux: "pipx install checkov", docs: "https://www.checkov.io/2.Basics/Installing%20Checkov.html" }
  },
  {
    binary: "kubescape",
    name: "Kubescape",
    category: "security",
    version: ["version"],
    purpose: "Kubernetes posture scanning.",
    install: { winget: "kubescape.kubescape", brew: "kubescape", docs: "https://kubescape.io/docs/install-cli/" }
  },

  // ── Linters & validators ─────────────────────────────────────────────────
  {
    binary: "hadolint",
    name: "Hadolint",
    category: "lint",
    version: ["--version"],
    purpose: "Dockerfile linter.",
    anyArgs: true,
    recommendFor: ["docker"],
    install: { winget: "hadolint.hadolint", brew: "hadolint", docs: "https://github.com/hadolint/hadolint#install" }
  },
  {
    binary: "shellcheck",
    name: "ShellCheck",
    category: "lint",
    version: ["--version"],
    purpose: "Shell script linter (CI scripts, entrypoints).",
    anyArgs: true,
    recommendFor: ["shell"],
    install: { winget: "koalaman.shellcheck", brew: "shellcheck", linux: "sudo apt-get install -y shellcheck", docs: "https://github.com/koalaman/shellcheck#installing" }
  },
  {
    binary: "yamllint",
    name: "yamllint",
    category: "lint",
    version: ["--version"],
    purpose: "YAML syntax/style linter for workflows and manifests.",
    anyArgs: true,
    recommendFor: ["cicd", "kubernetes"],
    install: { brew: "yamllint", linux: "pipx install yamllint", docs: "https://yamllint.readthedocs.io/en/stable/quickstart.html" }
  },
  {
    binary: "actionlint",
    name: "actionlint",
    category: "lint",
    version: ["--version"],
    purpose: "GitHub Actions workflow linter.",
    anyArgs: true,
    recommendFor: ["github"],
    install: { winget: "rhysd.actionlint", brew: "actionlint", docs: "https://github.com/rhysd/actionlint/blob/main/docs/install.md" }
  },
  {
    binary: "tflint",
    name: "TFLint",
    category: "lint",
    version: ["--version"],
    purpose: "Terraform linter.",
    anyArgs: true,
    blockedArgs: ["--fix", "--init"],
    recommendFor: ["terraform"],
    install: { winget: "TerraformLinters.tflint", brew: "tflint", docs: "https://github.com/terraform-linters/tflint#installation" }
  },
  {
    binary: "kubeconform",
    name: "kubeconform",
    category: "lint",
    version: ["-v"],
    purpose: "Validate K8s manifests against schemas.",
    anyArgs: true,
    recommendFor: ["kubernetes"],
    install: { winget: "YannHamon.kubeconform", brew: "kubeconform", docs: "https://github.com/yannh/kubeconform#installation" }
  },
  {
    binary: "kube-linter",
    name: "KubeLinter",
    category: "lint",
    version: ["version"],
    purpose: "K8s manifest best-practice linter.",
    readOnly: [["lint"], ["checks", "list"]],
    recommendFor: ["kubernetes"],
    install: { winget: "stackrox.kube-linter", brew: "kube-linter", docs: "https://docs.kubelinter.io/#/?id=installing-kubelinter" }
  },
  {
    binary: "ansible-lint",
    name: "ansible-lint",
    category: "lint",
    version: ["--version"],
    purpose: "Ansible playbook linter (check only: it loads plugins from the repo).",
    recommendFor: ["ansible"],
    install: { brew: "ansible-lint", linux: "pipx install ansible-lint", docs: "https://ansible.readthedocs.io/projects/lint/installing/" }
  },

  // ── Observability ────────────────────────────────────────────────────────
  {
    binary: "promtool",
    name: "promtool (Prometheus)",
    category: "observability",
    version: ["--version"],
    purpose: "Validate Prometheus config and alert rules.",
    readOnly: [["check", "config"], ["check", "rules"], ["check", "metrics"]],
    recommendFor: ["prometheus"],
    install: { winget: "Prometheus.Prometheus", brew: "prometheus", docs: "https://prometheus.io/download/" }
  },

  // ── Runtimes & build tools ───────────────────────────────────────────────
  {
    binary: "node",
    name: "Node.js",
    category: "build",
    version: ["--version"],
    purpose: "JS runtime used by most CI toolchains.",
    recommendFor: ["node"],
    install: { winget: "OpenJS.NodeJS.LTS", brew: "node", docs: "https://nodejs.org/en/download" }
  },
  {
    binary: "npm",
    name: "npm",
    category: "build",
    version: ["--version"],
    purpose: "Dependency tree, outdated and audit checks (lockfile drift triage).",
    readOnly: [["ls"], ["outdated"], ["audit"], ["config", "list"], ["doctor"]],
    blockedArgs: ["fix", "--fix"],
    recommendFor: ["node"],
    install: { winget: "OpenJS.NodeJS.LTS", brew: "node", docs: "https://docs.npmjs.com/downloading-and-installing-node-js-and-npm" }
  },
  {
    binary: "python",
    name: "Python",
    category: "build",
    version: ["--version"],
    purpose: "Python runtime (Ansible, Checkov, many CI scripts).",
    recommendFor: ["python"],
    install: { winget: "Python.Python.3.12", brew: "python", linux: "sudo apt-get install -y python3 python3-pip", docs: "https://www.python.org/downloads/" }
  },
  {
    binary: "go",
    name: "Go",
    category: "build",
    version: ["version"],
    purpose: "Go toolchain; module graph and env checks.",
    readOnly: [["env"], ["list"], ["mod", "verify"], ["mod", "graph"], ["mod", "why"]],
    recommendFor: ["go"],
    install: { winget: "GoLang.Go", brew: "go", docs: "https://go.dev/doc/install" }
  },
  {
    binary: "java",
    name: "Java (JDK)",
    category: "build",
    version: ["-version"],
    purpose: "JVM runtime for Maven/Gradle builds.",
    recommendFor: ["java"],
    install: { winget: "EclipseAdoptium.Temurin.21.JDK", brew: "openjdk", linux: "sudo apt-get install -y openjdk-21-jdk", docs: "https://adoptium.net" }
  },
  {
    binary: "mvn",
    name: "Maven",
    category: "build",
    version: ["--version"],
    purpose: "Java build tool.",
    recommendFor: ["maven"],
    install: { brew: "maven", linux: "sudo apt-get install -y maven", docs: "https://maven.apache.org/install.html" }
  },
  {
    binary: "gradle",
    name: "Gradle",
    category: "build",
    version: ["--version"],
    purpose: "JVM build tool (prefer the repo's ./gradlew).",
    recommendFor: ["gradle"],
    install: { brew: "gradle", docs: "https://gradle.org/install/" }
  },
  {
    binary: "dotnet",
    name: ".NET SDK",
    category: "build",
    version: ["--version"],
    purpose: ".NET build toolchain.",
    readOnly: [["--info"], ["--list-sdks"], ["--list-runtimes"]],
    recommendFor: ["dotnet"],
    install: { winget: "Microsoft.DotNet.SDK.8", brew: "--cask dotnet-sdk", docs: "https://dotnet.microsoft.com/download" }
  },
  {
    binary: "make",
    name: "GNU Make",
    category: "build",
    version: ["--version"],
    purpose: "Makefile-driven build/deploy targets (check only: `make -n` still runs $(shell ...)).",
    recommendFor: ["make"],
    install: { winget: "ezwinports.make", brew: "make", linux: "sudo apt-get install -y make", docs: "https://www.gnu.org/software/make/" }
  },

  // ── Utilities ────────────────────────────────────────────────────────────
  {
    binary: "jq",
    name: "jq",
    category: "utils",
    version: ["--version"],
    purpose: "JSON processing in pipelines.",
    install: { winget: "jqlang.jq", brew: "jq", linux: "sudo apt-get install -y jq", docs: "https://jqlang.github.io/jq/download/" }
  },
  {
    binary: "yq",
    name: "yq",
    category: "utils",
    version: ["--version"],
    purpose: "YAML processing in pipelines.",
    install: { winget: "MikeFarah.yq", brew: "yq", docs: "https://github.com/mikefarah/yq#install" }
  },
  {
    binary: "curl",
    name: "curl",
    category: "utils",
    version: ["--version"],
    purpose: "HTTP health checks in scripts.",
    install: { winget: "cURL.cURL", brew: "curl", linux: "sudo apt-get install -y curl", docs: "https://curl.se/download.html" }
  },
  {
    binary: "openssl",
    name: "OpenSSL",
    category: "utils",
    version: ["version"],
    purpose: "TLS/certificate debugging.",
    install: { winget: "ShiningLight.OpenSSL.Light", brew: "openssl", linux: "sudo apt-get install -y openssl", docs: "https://www.openssl.org/source/" }
  },
  {
    binary: "ssh",
    name: "OpenSSH client",
    category: "utils",
    version: ["-V"],
    purpose: "Remote access and git-over-SSH.",
    install: { brew: "openssh", linux: "sudo apt-get install -y openssh-client", docs: "https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse" }
  }
];

const BY_BINARY = new Map(TOOL_CATALOG.map((tool) => [tool.binary, tool]));

export function getTool(binary) {
  return BY_BINARY.get(binary) || null;
}

/** Best install command for this OS, falling back to the docs link. */
export function installHint(tool, platform = process.platform) {
  const { winget, brew, linux, docs } = tool.install || {};
  if (platform === "win32" && winget) {
    return `winget install --id ${winget} -e`;
  }
  if (platform === "darwin" && brew) {
    return `brew install ${brew}`;
  }
  if (platform === "linux" && linux) {
    return linux;
  }
  return docs ? `See ${docs}` : "No install hint available.";
}
