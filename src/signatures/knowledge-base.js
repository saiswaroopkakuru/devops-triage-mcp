/**
 * Comprehensive DevOps Failure Signature & Root-Cause Triage Catalog.
 * Maps CI/CD, Docker, and Kubernetes error patterns to:
 *  - where: Exact architectural layer & triage boundary
 *  - what: Failure classification & severity
 *  - why: Underlying root cause
 *  - verifyCommands: Exact read-only commands to confirm
 *  - fixSteps: Immediate remediation steps
 *  - automation: Prevention & self-healing automation blueprint
 */
export const FAILURE_SIGNATURES = [
  // ============================================================================
  // KUBERNETES SIGNATURES
  // ============================================================================
  {
    id: "K8S_OOM_KILLED",
    domain: "kubernetes",
    severity: "critical",
    layer: "Kubernetes :: Pod Cgroup / Container Memory Limit",
    title: "Container terminated by Linux kernel OOMKiller (OOMKilled / Exit Code 137)",
    patterns: [
      /\bOOMKilled\b/i,
      /Reason:\s*OOMKilled/i,
      /Memory cgroup out of memory/i,
      /Last State:\s*Terminated[\s\S]{0,160}Exit Code:\s*137/i
    ],
    rootCause:
      "The container's working-set memory exceeded its Kubernetes `resources.limits.memory` (or the underlying Node ran out of allocatable RAM), triggering the Linux cgroup OOM killer (SIGKILL / 137). Common causes: unbounded language runtime heap (JVM `-Xmx`, Node `--max-old-space-size`), memory leak, or under-sized container limits during traffic/batch spikes.",
    verifyCommands: [
      "kubectl describe pod <pod> -n <namespace>",
      "kubectl logs <pod> -n <namespace> --previous --tail=100",
      "kubectl top pod <pod> -n <namespace> --containers",
      "kubectl describe node <node-name>"
    ],
    fixSteps: [
      "Increase `resources.requests.memory` and `resources.limits.memory` on the Deployment/StatefulSet container spec to cover peak working set + 25% headroom.",
      "Cap runtime heap below container memory limit (e.g. `NODE_OPTIONS=--max-old-space-size=<75% of limit>` or JVM `-XX:MaxRAMPercentage=75.0`) so GC runs before cgroup OOMKill.",
      "Inspect `--previous` container logs right before exit to identify the request or batch payload that spiked memory."
    ],
    automation: {
      template: "k8s-resilience-manifest",
      strategy:
        "Enforce container memory request/limit ratios via CI manifest policy checks, set runtime heap env vars automatically, configure Prometheus `kube_pod_container_status_last_terminated_reason{reason='OOMKilled'}` alerts, and attach VPA (VerticalPodAutoscaler) in recommendation mode."
    }
  },
  {
    id: "K8S_CRASHLOOP_BACKOFF",
    domain: "kubernetes",
    severity: "critical",
    layer: "Kubernetes :: Kubelet Container Runtime / Application Startup",
    title: "Pod stuck in CrashLoopBackOff (repeated container startup crash)",
    patterns: [
      /\bCrashLoopBackOff\b/i,
      /back-off \S+ restarting failed container/i
    ],
    rootCause:
      "CrashLoopBackOff is a kubelet backoff loop, not the root error itself: PID 1 inside the container is exiting repeatedly. Typical causes are unhandled startup exceptions, unreachable upstream DB/Redis, missing environment variables/secrets, bad CLI flags in `command`/`args`, or an overly aggressive `livenessProbe` killing the app before initialization finishes.",
    verifyCommands: [
      "kubectl logs <pod> -n <namespace> --previous --tail=150",
      "kubectl describe pod <pod> -n <namespace>",
      "kubectl get events -n <namespace> --sort-by=.lastTimestamp"
    ],
    fixSteps: [
      "Read `--previous` logs (`kubectl logs <pod> --previous`) and `Last State: Terminated (Exit Code)` in `kubectl describe pod` to isolate the exact crash stacktrace.",
      "If exit code is 137 or liveness probe failed right before restart, add a `startupProbe` (`failureThreshold: 30, periodSeconds: 5`) so slow boots are not killed by liveness checks.",
      "Verify every referenced `ConfigMap`, `Secret`, and downstream service DNS/port is reachable from the namespace."
    ],
    automation: {
      template: "self-healing-deploy",
      strategy:
        "Gate CI/CD deployments with `kubectl rollout status --timeout=180s` paired with automatic diagnostic capture (`logs --previous` + `describe`) and automatic `kubectl rollout undo` on CrashLoopBackOff."
    }
  },
  {
    id: "K8S_IMAGE_PULL_BACKOFF",
    domain: "kubernetes",
    severity: "high",
    layer: "Kubernetes :: CRI Image Pull & Registry Authentication",
    title: "ImagePullBackOff / ErrImagePull (container image cannot be pulled)",
    patterns: [
      /\bImagePullBackOff\b/i,
      /\bErrImagePull\b/i,
      /Failed to pull image/i,
      /pull access denied.*repository does not exist or may require/i,
      /rpc error: code = (Unknown|NotFound).*manifest for .* not found/i
    ],
    rootCause:
      "Kubelet's Container Runtime Interface (containerd/CRI-O) could not pull the container image. Either the image tag was never pushed by CI, the image repository/digest has a typo, `imagePullSecrets` / node IAM role lacks permission to private ECR/GHCR/GCR/ACR, or Docker Hub anonymous rate limits were hit.",
    verifyCommands: [
      "kubectl describe pod <pod> -n <namespace>",
      "kubectl get serviceaccount default -n <namespace> -o yaml",
      "kubectl get secret -n <namespace>"
    ],
    fixSteps: [
      "Check the exact `Failed to pull image` event message in `kubectl describe pod` to distinguish `manifest unknown` (wrong tag) from `401/403 unauthorized` (missing registry auth).",
      "Verify the image tag exists in the container registry and prefer immutable SHA digests (`image@sha256:...`) emitted directly from the CI build job.",
      "Attach a valid `kubernetes.io/dockerconfigjson` secret via `imagePullSecrets` or grant ECR/GAR pull IAM permissions to the worker node role."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Pass the exact immutable image digest from the Docker build step directly into `kubectl`/`helm` deploy in CI, and verify image manifest existence (`docker buildx imagetools inspect`) before applying manifests."
    }
  },
  {
    id: "K8S_CONFIG_OR_SECRET_MISSING",
    domain: "kubernetes",
    severity: "high",
    layer: "Kubernetes :: Kubelet Pod Sandbox Configuration (Secrets / ConfigMaps)",
    title: "CreateContainerConfigError (missing Secret, ConfigMap, or key)",
    patterns: [
      /\bCreateContainerConfigError\b/i,
      /\bCreateContainerError\b/i,
      /secret "[^"]+" not found/i,
      /configmap "[^"]+" not found/i,
      /couldn't find key \S+ in (Secret|ConfigMap)/i
    ],
    rootCause:
      "The Pod spec references a `Secret` or `ConfigMap` (or a specific key inside `envFrom` / `valueFrom` / `volumes`) that does not exist in the target namespace.",
    verifyCommands: [
      "kubectl describe pod <pod> -n <namespace>",
      "kubectl get configmap,secret -n <namespace>"
    ],
    fixSteps: [
      "Check `Events` in `kubectl describe pod` for the exact missing Secret/ConfigMap name and key.",
      "Create or sync the missing Secret/ConfigMap in the same namespace (`-n <namespace>`), or mark non-critical keys `optional: true`."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Manage Secrets declaratively via External Secrets Operator / SealedSecrets and validate ConfigMap/Secret references in CI with `kubectl apply --dry-run=server` before deployment."
    }
  },
  {
    id: "K8S_PENDING_RESOURCES",
    domain: "kubernetes",
    severity: "high",
    layer: "Kubernetes :: kube-scheduler / Cluster Capacity",
    title: "Pod stuck Pending due to Insufficient CPU / Memory / Ephemeral-Storage",
    patterns: [
      /\bFailedScheduling\b[\s\S]{0,200}Insufficient (cpu|memory|ephemeral-storage|nvidia\.com\/gpu)/i,
      /\d+\/\d+ nodes are available:.*Insufficient (cpu|memory)/i
    ],
    rootCause:
      "No worker node has enough free allocatable CPU, memory, or GPU capacity to satisfy the pod's `resources.requests`. Either cluster autoscaler hit max node limits, existing pods have inflated requests, or nodes are cordoned.",
    verifyCommands: [
      "kubectl describe pod <pod> -n <namespace>",
      "kubectl describe nodes",
      "kubectl top nodes"
    ],
    fixSteps: [
      "Compare pod `resources.requests` against node allocatable capacity (`kubectl describe nodes`).",
      "Right-size over-requested workloads, evict completed/orphaned jobs, or expand the node group / Cluster Autoscaler / Karpenter NodePool max limits."
    ],
    automation: {
      template: "k8s-resilience-manifest",
      strategy:
        "Configure Cluster Autoscaler or Karpenter NodePools with capacity headroom alerts when cluster allocatable utilization exceeds 80%."
    }
  },
  {
    id: "K8S_PENDING_TAINT_AFFINITY",
    domain: "kubernetes",
    severity: "high",
    layer: "Kubernetes :: kube-scheduler / Taints, Tolerations & Node Affinity",
    title: "Pod stuck Pending due to untolerated node taints or unmatched nodeSelector/affinity",
    patterns: [
      /\bFailedScheduling\b[\s\S]{0,220}had untolerated taint/i,
      /\d+\/\d+ nodes are available:.*node\(s\) didn't match Pod's node affinity\/selector/i
    ],
    rootCause:
      "The scheduler rejected every node because nodes carry taints (e.g., dedicated GPU/spot pools, `node.kubernetes.io/not-ready`, or `disk-pressure`) without a matching pod `toleration`, or `nodeSelector`/`nodeAffinity` labels do not exist on any active node.",
    verifyCommands: [
      "kubectl describe pod <pod> -n <namespace>",
      "kubectl get nodes --show-labels",
      "kubectl get nodes -o custom-columns=NAME:.metadata.name,TAINTS:.spec.taints"
    ],
    fixSteps: [
      "Inspect node labels and taints with `kubectl get nodes --show-labels` and match them against the pod's `nodeSelector`, `affinity`, and `tolerations`.",
      "Add the required `tolerations` if targeting a tainted node pool, or fix the mismatched node label."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Validate workload nodeSelectors/tolerations against cluster NodePool definitions during Helm/Kustomize CI linting."
    }
  },
  {
    id: "K8S_PENDING_PVC",
    domain: "kubernetes",
    severity: "high",
    layer: "Kubernetes :: CSI Storage / PersistentVolumeClaim Binding",
    title: "Pod stuck Pending or ContainerCreating due to unbound PVC or volume mount failure",
    patterns: [
      /persistentvolumeclaim "[^"]+" not found/i,
      /pod has unbound immediate PersistentVolumeClaims/i,
      /\bFailedAttachVolume\b|\bFailedMount\b/i,
      /Multi-Attach error for volume/i
    ],
    rootCause:
      "Storage provisioning or attachment failed: either the `StorageClass` lacks a working CSI provisioner, the EBS/PD volume lives in a different Availability Zone than the scheduled node, or a `ReadWriteOnce` volume is still attached to an old node during rollout (`Multi-Attach error`).",
    verifyCommands: [
      "kubectl get pvc,pv -n <namespace>",
      "kubectl describe pvc <pvc-name> -n <namespace>",
      "kubectl get storageclass"
    ],
    fixSteps: [
      "Ensure the `StorageClass` exists, uses `volumeBindingMode: WaitForFirstConsumer` (prevents cross-AZ scheduling mismatch), and the CSI driver pods in `kube-system` are healthy.",
      "For `Multi-Attach error` on `ReadWriteOnce` volumes, switch Deployment `strategy.type` from `RollingUpdate` to `Recreate` or use a StatefulSet."
    ],
    automation: {
      template: "k8s-resilience-manifest",
      strategy:
        "Standardize `WaitForFirstConsumer` StorageClasses and lint Deployments mounting `ReadWriteOnce` PVCs to enforce `Recreate` strategy or StatefulSet."
    }
  },
  {
    id: "K8S_PROBE_FAILURE",
    domain: "kubernetes",
    severity: "high",
    layer: "Kubernetes :: Kubelet Health Probes (Readiness / Liveness / Startup)",
    title: "Readiness or Liveness probe failing (traffic dropped or container restarted)",
    patterns: [
      /\bUnhealthy\b.*(Readiness|Liveness|Startup) probe failed/i,
      /(Readiness|Liveness) probe failed: (Get|HTTP probe failed|dial tcp)/i
    ],
    rootCause:
      "Kubelet's HTTP/TCP/Exec probe against the container failed. Either the probe port/path doesn't match the port the app actually binds (e.g. app binds `127.0.0.1` instead of `0.0.0.0`, or port `3000` vs `8080`), the health endpoint checks a slow external dependency and times out, or `initialDelaySeconds` is shorter than app boot time.",
    verifyCommands: [
      "kubectl describe pod <pod> -n <namespace>",
      "kubectl logs <pod> -n <namespace> --tail=100",
      "kubectl get endpoints <service> -n <namespace>"
    ],
    fixSteps: [
      "Verify the app listens on `0.0.0.0:<containerPort>` (not `127.0.0.1`, because kubelet probes from the node IP!) and the probe `path`/`port` matches.",
      "Decouple `livenessProbe` (lightweight process responsiveness check only) from `readinessProbe` (dependency readiness), and add a `startupProbe` for slow cold starts."
    ],
    automation: {
      template: "k8s-resilience-manifest",
      strategy:
        "Standardize distinct `/healthz` (liveness) and `/readyz` (readiness) endpoints plus `startupProbe` defaults in Helm base templates."
    }
  },
  {
    id: "K8S_SERVICE_NO_ENDPOINTS",
    domain: "kubernetes",
    severity: "high",
    layer: "Kubernetes :: Service Discovery / Endpoints & Label Selectors",
    title: "Service has 0 active Endpoints (selector mismatch, port mismatch, or unready pods)",
    patterns: [
      /Endpoints:\s*<none>/i,
      /no endpoints available for service/i,
      /upstream connect error or disconnect\/reset before headers/i,
      /502 Bad Gateway|503 Service Temporarily Unavailable/i
    ],
    rootCause:
      "Traffic reaching Ingress/Service fails because the Kubernetes `Endpoints` / `EndpointSlice` object has zero ready pod IPs. Either `service.spec.selector` labels don't match `pod.metadata.labels`, all backing pods are failing `readinessProbe`, or `targetPort` points to the wrong container port.",
    verifyCommands: [
      "kubectl get svc,endpoints -n <namespace>",
      "kubectl describe svc <service> -n <namespace>",
      "kubectl get pods -n <namespace> --show-labels"
    ],
    fixSteps: [
      "Compare `Selector` in `kubectl describe svc <service>` against `kubectl get pods --show-labels`—every selector key/value must match.",
      "Verify `targetPort` on the Service matches the actual `containerPort` listening inside the Pod, and confirm pods show `READY 1/1`."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Run static Service-to-Deployment selector & port consistency checks in CI and execute a post-deploy smoke probe against the Service endpoint."
    }
  },
  {
    id: "K8S_NODE_NOT_READY_OR_PRESSURE",
    domain: "kubernetes",
    severity: "critical",
    layer: "Kubernetes :: Worker Node / Kubelet & Host Resources",
    title: "Kubernetes Node NotReady or experiencing DiskPressure / MemoryPressure / PIDPressure",
    patterns: [
      /\bNodeNotReady\b/i,
      /\bDiskPressure\b|\bMemoryPressure\b|\bPIDPressure\b/i,
      /PLEG is not healthy/i,
      /\bNotReady\b\s+(control-plane|worker|<none>)/i
    ],
    rootCause:
      "A cluster node's kubelet stopped posting healthy heartbeats or crossed eviction thresholds (root/image disk >85% full, host RAM exhausted, container runtime/PLEG wedged, or CNI networking plugin crashed).",
    verifyCommands: [
      "kubectl get nodes -o wide",
      "kubectl describe node <node-name>",
      "kubectl get pods -n kube-system -o wide"
    ],
    fixSteps: [
      "Inspect `Conditions` and `Events` in `kubectl describe node <node-name>` to see whether `DiskPressure`, `MemoryPressure`, CNI (`aws-node`/`calico`/`cilium`), or containerd/PLEG failed.",
      "Cordon and drain unhealthy nodes (`kubectl cordon <node>`) if managed by an Auto Scaling Group / NodePool so replacement nodes launch cleanly."
    ],
    automation: {
      template: "k8s-resilience-manifest",
      strategy:
        "Enable managed node auto-repair, configure kubelet image garbage collection thresholds, and enforce `ephemeral-storage` limits on all pods so runaway logs cannot trigger node-wide DiskPressure."
    }
  },
  {
    id: "K8S_CLUSTER_UNREACHABLE_OR_AUTH",
    domain: "kubernetes",
    severity: "high",
    layer: "Kubernetes :: Control Plane API Connectivity & Kubeconfig Auth",
    title: "Kubernetes API server unreachable, RBAC forbidden, or kubeconfig credentials expired",
    patterns: [
      /The connection to the server .* was refused/i,
      /Unable to connect to the server: dial tcp/i,
      /error: You must be logged in to the server \(Unauthorized\)/i,
      /exec: executable (aws|gke-gcloud-auth-plugin|kubelogin) not found/i,
      /Error from server \(Forbidden\): .* cannot (get|list|create|patch|delete)/i
    ],
    rootCause:
      "Client cannot authenticate to or reach the Kubernetes API server: kubeconfig points to a stopped local cluster (`localhost:8080` / minikube / kind / Docker Desktop K8s), cloud IAM exec token expired (`aws eks update-kubeconfig`, `gcloud container clusters get-credentials`), VPN/private endpoint tunnel is disconnected, or the ServiceAccount/User lacks RBAC RoleBinding.",
    verifyCommands: [
      "kubectl config current-context",
      "kubectl config get-contexts",
      "kubectl auth can-i --list"
    ],
    fixSteps: [
      "Confirm active context (`kubectl config current-context`) and refresh cloud cluster credentials (e.g., `aws eks update-kubeconfig --name <cluster>` or `gcloud container clusters get-credentials <cluster>`).",
      "If local cluster (`127.0.0.1` / `localhost` refused), start Docker Desktop Kubernetes, `minikube start`, or `kind`.",
      "For `Forbidden` errors, grant the missing verb/resource via a `Role`/`ClusterRole` and `RoleBinding`."
    ],
    automation: {
      template: "self-healing-deploy",
      strategy:
        "Use short-lived OIDC workload federation in CI/CD instead of static kubeconfigs, and run `kubectl auth can-i` preflight checks before deployments."
    }
  },

  // ============================================================================
  // DOCKER & CONTAINER SIGNATURES
  // ============================================================================
  {
    id: "DOCKER_DAEMON_UNREACHABLE",
    domain: "docker",
    severity: "critical",
    layer: "Docker :: Host Daemon / Engine Socket",
    title: "Docker daemon is not running or socket permission denied",
    patterns: [
      /Cannot connect to the Docker daemon/i,
      /error during connect:.*dockerDesktopLinuxEngine/i,
      /dial unix \/var\/run\/docker\.sock: connect: (permission denied|no such file or directory)/i,
      /Is the docker daemon running\?/i
    ],
    rootCause:
      "The Docker CLI cannot reach `dockerd`: either Docker Desktop / `docker.service` is stopped, the current user lacks permission on `/var/run/docker.sock`, or a Docker-in-Docker CI job is missing the `docker:dind` service / socket mount.",
    verifyCommands: [
      "docker version",
      "docker context ls"
    ],
    fixSteps: [
      "Start the Docker engine (`Start-Service com.docker.service` / open Docker Desktop on Windows/macOS, or `sudo systemctl start docker` on Linux).",
      "On Linux socket `permission denied`, add the user to the `docker` group (`sudo usermod -aG docker $USER`) or run rootless Docker context.",
      "In CI pipelines, ensure the runner provides a Docker daemon (e.g., `services: [docker:dind]` in GitLab CI or `ubuntu-latest` VM runner in GitHub Actions)."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Add a fast `docker info` preflight gate at the top of local build scripts and CI jobs so daemon unavailability fails fast with an actionable message."
    }
  },
  {
    id: "DOCKER_EXIT_137_OOM",
    domain: "docker",
    severity: "critical",
    layer: "Docker :: Container Cgroup Memory / SIGKILL",
    title: "Container exited with code 137 (OOMKilled or SIGKILL)",
    patterns: [
      /"OOMKilled":\s*true/i,
      /Exited \(137\)/i,
      /exit code 137/i
    ],
    rootCause:
      "The container received `SIGKILL` (128 + 9 = 137). Most commonly `OOMKilled: true` because container memory exceeded `--memory` / Compose `mem_limit` or Docker Desktop VM memory allocation (often default 2-4GB); otherwise `docker stop` timed out after 10s because PID 1 ignored `SIGTERM`.",
    verifyCommands: [
      "docker inspect <container> --format \"OOMKilled={{.State.OOMKilled}} ExitCode={{.State.ExitCode}} Error={{.State.Error}}\"",
      "docker stats --no-stream",
      "docker logs --tail 100 <container>"
    ],
    fixSteps: [
      "Check `docker inspect <container>` for `State.OOMKilled`: if `true`, raise container `deploy.resources.limits.memory` / Docker Desktop VM RAM limit and bound app runtime heap.",
      "If `OOMKilled` is `false`, use `exec` form `ENTRYPOINT [\"node\", \"server.js\"]` (not shell string form) or add `init: true` (`tini`) so `SIGTERM` reaches your app cleanly."
    ],
    automation: {
      template: "docker-hardening",
      strategy:
        "Add `init: true`, explicit memory limits aligned with runtime heap flags, and `HEALTHCHECK` blocks in `docker-compose.yml`."
    }
  },
  {
    id: "DOCKER_EXIT_127_ENTRYPOINT_OR_CRLF",
    domain: "docker",
    severity: "high",
    layer: "Docker :: Image Entrypoint / PATH or Windows CRLF Shebang",
    title: "Container failed with Exit Code 127 (command not found or Windows CRLF in entrypoint.sh)",
    patterns: [
      /Exited \(127\)/i,
      /exit code 127/i,
      /exec: "[^"]+": executable file not found in \$PATH/i,
      /env: 'bash\\r': No such file or directory/i,
      /no such file or directory.*entrypoint/i
    ],
    rootCause:
      "Exit code 127 means the entrypoint/CMD binary could not be executed. Three classic causes: (1) binary isn't installed or not in `PATH` in the final multi-stage image, (2) a shell script checked out on Windows has `CRLF` (`\\r\\n`) line endings causing Linux kernel shebang `#!/usr/bin/env bash\\r` to fail with `no such file or directory`, or (3) a glibc dynamically linked binary was copied into an `alpine` (musl) image.",
    verifyCommands: [
      "docker inspect <container>",
      "docker logs <container>"
    ],
    fixSteps: [
      "Normalize shell scripts to LF line endings (`*.sh text eol=lf` in `.gitattributes`, or `sed -i 's/\\r$//' entrypoint.sh` inside `Dockerfile`).",
      "Verify the binary exists in the final stage of multi-stage builds and matches libc (`alpine` uses musl—use `node:20-bookworm-slim` or install `libc6-compat` if needed)."
    ],
    automation: {
      template: "docker-hardening",
      strategy:
        "Enforce `*.sh text eol=lf` in `.gitattributes` and run a CI post-build container smoke check (`docker run --rm <image> --version`) before pushing images."
    }
  },
  {
    id: "DOCKER_EXIT_126_PERMISSION",
    domain: "docker",
    severity: "high",
    layer: "Docker :: Filesystem Permissions / Non-Root User",
    title: "Container failed with Exit Code 126 (permission denied / non-executable entrypoint)",
    patterns: [
      /Exited \(126\)/i,
      /exit code 126/i,
      /permission denied:\s*unknown.*entrypoint/i,
      /exec:\s*"[^"]+":\s*permission denied/i,
      /EACCES: permission denied, (open|mkdir)/i
    ],
    rootCause:
      "The entrypoint script lacks the executable bit (`chmod +x`), or the container runs as a non-root `USER` while mounted host volumes or `COPY` directories are owned by `root:root`.",
    verifyCommands: [
      "docker inspect <container>",
      "docker logs <container>"
    ],
    fixSteps: [
      "Add `RUN chmod +x /app/entrypoint.sh` and `COPY --chown=appuser:appgroup . .` in the `Dockerfile` before switching `USER`.",
      "Ensure host bind-mount directories or named volume paths are writable by the container's UID/GID."
    ],
    automation: {
      template: "docker-hardening",
      strategy:
        "Lint Dockerfiles with Hadolint and run automated container startup smoke tests under the non-root UID in CI."
    }
  },
  {
    id: "DOCKER_PORT_CONFLICT",
    domain: "docker",
    severity: "medium",
    layer: "Docker :: Host Network / Port Binding",
    title: "Host port already in use (port binding conflict)",
    patterns: [
      /Bind for [\d.:]+:\d+ failed: port is already allocated/i,
      /bind: address already in use/i,
      /bind: An attempt was made to access a socket in a way forbidden by its access permissions/i
    ],
    rootCause:
      "Another container, local host service, or Windows `WinNAT`/Hyper-V reserved port range already occupies the host port requested by `-p <host>:<container>`.",
    verifyCommands: [
      "docker ps --format \"table {{.ID}}\\t{{.Names}}\\t{{.Ports}}\""
    ],
    fixSteps: [
      "Check `docker ps` for another container publishing the same host port and stop it, or remap the host port (e.g. `8081:8080`).",
      "On Windows `forbidden by its access permissions`, check `netsh interface ipv4 show excludedportrange protocol=tcp` and pick a port outside Hyper-V reserved ranges."
    ],
    automation: {
      template: "docker-hardening",
      strategy:
        "Parameterize published host ports in `docker-compose.yml` (`${APP_PORT:-8080}:8080`) and add pre-up port availability checks."
    }
  },
  {
    id: "DOCKER_ARCH_MISMATCH",
    domain: "docker",
    severity: "high",
    layer: "Docker :: CPU Architecture / Multi-Arch Manifest",
    title: "exec format error (CPU architecture mismatch: arm64 vs amd64)",
    patterns: [
      /exec format error/i,
      /no matching manifest for linux\/(amd64|arm64)/i
    ],
    rootCause:
      "An image built on Apple Silicon / ARM64 (`linux/arm64`) is being run on an `x86_64` (`linux/amd64`) Linux server/Kubernetes node (or vice versa), or an entrypoint script is missing its `#!/bin/sh` shebang header.",
    verifyCommands: [
      "docker image inspect <image> --format \"{{.Os}}/{{.Architecture}}\""
    ],
    fixSteps: [
      "Build targeting the deployment cluster architecture explicitly: `docker buildx build --platform linux/amd64,linux/arm64 ...`.",
      "If architectures already match, verify the entrypoint script starts with a valid shebang (`#!/usr/bin/env sh`)."
    ],
    automation: {
      template: "docker-hardening",
      strategy:
        "Enforce `docker buildx` with explicit `--platform linux/amd64` (or multi-arch manifest) in CI image build pipelines."
    }
  },
  {
    id: "DOCKER_BUILD_CONTEXT_COPY_FAIL",
    domain: "docker",
    severity: "medium",
    layer: "Docker :: BuildKit / Build Context & .dockerignore",
    title: "Docker build COPY/ADD failed (file missing from build context or excluded by .dockerignore)",
    patterns: [
      /COPY failed: file not found in build context or excluded by \.dockerignore/i,
      /failed to compute cache key:.*not found/i
    ],
    rootCause:
      "The `COPY` source path in the `Dockerfile` is either outside the build context directory passed to `docker build`, misspelled, not yet generated before `docker build`, or excluded by `.dockerignore`.",
    verifyCommands: [
      "git status"
    ],
    fixSteps: [
      "Verify the `docker build -f <Dockerfile> <context-dir>` context root contains the referenced path (paths in `COPY` are relative to the build context, not the Dockerfile folder!).",
      "Check `.dockerignore` for rules excluding `dist/`, `build/`, or config files needed by `COPY`."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Run build-context verification in CI and move compile steps inside a multi-stage `Dockerfile` so image builds don't depend on pre-built host artifacts."
    }
  },
  {
    id: "DOCKER_CONTAINER_LOCALHOST_NETWORK",
    domain: "docker",
    severity: "high",
    layer: "Docker :: Bridge Network / Inter-Container Service Discovery",
    title: "Connection refused to 127.0.0.1/localhost inside container (network namespace isolation)",
    patterns: [
      /ECONNREFUSED 127\.0\.0\.1:(5432|3306|6379|27017|8080|9092)/i,
      /connect: connection refused.*(127\.0\.0\.1|localhost):(5432|3306|6379|27017)/i
    ],
    rootCause:
      "Inside a Docker container, `localhost` / `127.0.0.1` refers to the container's own isolated network namespace—NOT sibling containers (like Postgres/Redis) or the host machine. Or the sibling DB container hasn't finished initializing yet because Compose `depends_on` lacked `condition: service_healthy`.",
    verifyCommands: [
      "docker compose ps",
      "docker network ls"
    ],
    fixSteps: [
      "Replace `localhost` / `127.0.0.1` in container environment variables with the Compose service name (e.g. ` postgres:5432`, `redis:6379`) or `host.docker.internal` when targeting a host process.",
      "Add a `healthcheck` to the DB service and `depends_on: db: { condition: service_healthy }` so the app waits until the DB accepts TCP connections."
    ],
    automation: {
      template: "docker-hardening",
      strategy:
        "Use Compose `service_healthy` dependency ordering with exponential retry on startup DB connections."
    }
  },

  // ============================================================================
  // CI/CD PIPELINE SIGNATURES
  // ============================================================================
  {
    id: "CICD_OIDC_CLOUD_AUTH_FAIL",
    domain: "cicd",
    severity: "high",
    layer: "CI/CD :: Cloud IAM / OIDC Federation & Credentials",
    title: "CI/CD Cloud authentication or OIDC token exchange failed (AWS / GCP / Azure)",
    patterns: [
      /Could not assume role with OIDC/i,
      /Not authorized to perform sts:AssumeRoleWithWebIdentity/i,
      /Credentials could not be loaded, please check your action inputs/i,
      /google-github-actions\/auth failed/i,
      /AADSTS\d+:.*federated identity/i,
      /Unable to locate credentials\. You can configure credentials by running "aws configure"/i
    ],
    rootCause:
      "The CI job failed to authenticate to AWS/GCP/Azure: either `permissions: id-token: write` is missing on the GitHub Actions workflow/job, the IAM role trust policy `sub` claim restricts branch/environment (e.g., `main` only while running on a PR branch), or cloud credentials expired.",
    verifyCommands: [
      "gh run list --limit 5",
      "git status"
    ],
    fixSteps: [
      "Ensure the workflow/job declares `permissions: { id-token: write, contents: read }` in GitHub Actions.",
      "Verify the cloud IAM OIDC trust policy subject filter (`repo:<org>/<repo>:ref:refs/heads/...` or `environment:...`) matches the triggering ref/environment."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Lint workflow YAML files in CI for `id-token: write` whenever cloud auth steps are present, and separate read-only `terraform plan` PR roles from `main`-only deploy roles."
    }
  },
  {
    id: "CICD_REGISTRY_AUTH_OR_RATE_LIMIT",
    domain: "cicd",
    severity: "high",
    layer: "CI/CD :: Container / Package Registry Authentication",
    title: "Registry authentication failed or pull rate limit exceeded in CI",
    patterns: [
      /toomanyrequests: You have reached your pull rate limit/i,
      /unauthorized: authentication required/i,
      /denied: installation not allowed to Write organization package/i,
      /npm ERR! code E401|npm error code E401|401 Unauthorized - GET https:\/\/registry/i
    ],
    rootCause:
      "CI job lacks registry credentials, `packages: write` permission is missing for GHCR (`ghcr.io`), a Personal Access Token / deploy token expired, or unauthenticated Docker Hub pulls hit the per-IP rate limit on shared runners.",
    verifyCommands: [
      "gh run list --limit 5"
    ],
    fixSteps: [
      "For GHCR (`ghcr.io`), add `permissions: packages: write` to the job and log in via `docker/login-action` using `${{ secrets.GITHUB_TOKEN }}`.",
      "Authenticate to Docker Hub or mirror base images to ECR/GHCR/GAR to eliminate anonymous rate limits on shared CI runners."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Mirror base images into your private cloud registry and enforce OIDC/workload-scoped `GITHUB_TOKEN` registry login instead of static PATs."
    }
  },
  {
    id: "CICD_MISSING_SECRET_OR_ENV",
    domain: "cicd",
    severity: "high",
    layer: "CI/CD :: Pipeline Secrets & Environment Configuration",
    title: "Required CI secret or environment variable is empty or undefined",
    patterns: [
      /Input required and not supplied:\s*\S+/i,
      /Error: Secret \S+ is not set/i,
      /unbound variable/i,
      /Missing required environment variable/i
    ],
    rootCause:
      "A required repository/environment secret or variable evaluated to empty string. Common causes: the job runs on a fork PR (secrets are withheld), the job forgot `environment: production` where environment-scoped secrets live, or a secret name typo exists in `${{ secrets.NAME }}`.",
    verifyCommands: [
      "gh run list --limit 5"
    ],
    fixSteps: [
      "Verify the job specifies the matching `environment:` block if the secret is scoped to a GitHub/GitLab Environment.",
      "Check secret name spelling in the workflow YAML and skip deploy/secret-dependent steps on fork PRs (`if: github.event_name != 'pull_request'`)."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Add a fast fail-early env/secret validation step at job start that names every missing variable before expensive builds run."
    }
  },
  {
    id: "CICD_LOCKFILE_DRIFT",
    domain: "cicd",
    severity: "medium",
    layer: "CI/CD :: Dependency Installation & Lockfile Integrity",
    title: "Frozen lockfile mismatch (`npm ci` / `pnpm --frozen-lockfile` / `poetry` / `cargo`)",
    patterns: [
      /npm (ERR!|error) `npm ci` can only install packages when your package\.json and package-lock\.json are in sync/i,
      /ERR_PNPM_OUTDATED_LOCKFILE/i,
      /yarn install --frozen-lockfile[\s\S]{0,160}Your lockfile needs to be updated/i,
      /pyproject\.toml changed significantly since poetry\.lock was last generated/i
    ],
    rootCause:
      "Dependencies in `package.json` / `pyproject.toml` were edited without regenerating and committing the corresponding lockfile.",
    verifyCommands: [
      "git status",
      "git diff --stat"
    ],
    fixSteps: [
      "Run the package manager locally (`npm install`, `pnpm install`, `poetry lock --no-update`) to synchronize the lockfile and commit it."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Add a pre-commit / pre-push git hook verifying lockfile sync whenever manifest files (`package.json`, `pyproject.toml`) are staged."
    }
  },
  {
    id: "CICD_RUNNER_DISK_OR_MEMORY",
    domain: "cicd",
    severity: "critical",
    layer: "CI/CD :: Build Runner Resource Exhaustion (Disk / RAM)",
    title: "CI runner exhausted disk space (`ENOSPC`) or memory (`heap out of memory` / `exit 137`)",
    patterns: [
      /No space left on device|ENOSPC/i,
      /FATAL ERROR: .* Allocation failed - JavaScript heap out of memory/i,
      /The runner has received a shutdown signal|Process completed with exit code 137/i
    ],
    rootCause:
      "The CI runner ran out of disk (large Docker layers, uncleaned tool caches on standard hosted runners) or memory (parallel TypeScript/Webpack/Vite/Gradle builds exceeding runner RAM).",
    verifyCommands: [
      "gh run list --limit 5"
    ],
    fixSteps: [
      "For `No space left on device`, prune preinstalled unused runner SDKs or multi-stage build caches (`docker builder prune -af`) or switch to a larger runner.",
      "For OOM (`exit 137` / JS heap), cap build worker concurrency (`--maxWorkers=2`) and set `NODE_OPTIONS=--max-old-space-size=4096`."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Add pre-build runner disk cleanup and Docker BuildKit layer caching (`cache-from: type=gha`) to keep CI disk and RAM bounded."
    }
  },
  {
    id: "CICD_KUBE_ROLLOUT_FAILED",
    domain: "cicd",
    severity: "critical",
    layer: "CI/CD :: Post-Deploy Kubernetes Rollout Verification",
    title: "CI/CD deploy failed waiting for Kubernetes / Helm rollout (`progress deadline exceeded`)",
    patterns: [
      /error: deployment "[^"]+" exceeded its progress deadline/i,
      /timed out waiting for the condition/i,
      /UPGRADE FAILED: .* timed out waiting for the condition/i,
      /atomic release .* failed, rolling back/i
    ],
    rootCause:
      "The CI/CD pipeline applied new manifests/Helm chart, but the new ReplicaSet pods never became Ready within `progressDeadlineSeconds` (usually due to `CrashLoopBackOff`, `ImagePullBackOff`, missing secret, or failing `readinessProbe`). The triage boundary crosses from CI/CD into the target Kubernetes namespace.",
    verifyCommands: [
      "kubectl rollout status deployment/<name> -n <namespace>",
      "kubectl get pods -n <namespace>",
      "kubectl get events -n <namespace> --sort-by=.lastTimestamp"
    ],
    fixSteps: [
      "Triage the new ReplicaSet pods in the target Kubernetes namespace (`kubectl get pods`, `describe pod`, `logs --previous`) to find why pods failed readiness.",
      "Roll back immediately if production traffic is impacted: `kubectl rollout undo deployment/<name> -n <namespace>` or `helm rollback <release>`."
    ],
    automation: {
      template: "self-healing-deploy",
      strategy:
        "Automate deploy failure handling in CI: on `kubectl rollout status` failure, automatically dump `kubectl get pods`, `describe`, and `--previous` logs as a CI artifact, then trigger `kubectl rollout undo`."
    }
  },
  {
    id: "CICD_TERRAFORM_STATE_OR_PLAN_FAIL",
    domain: "cicd",
    severity: "high",
    layer: "CI/CD :: Infrastructure-as-Code (Terraform State / Lock / Drift)",
    title: "Terraform state lock contention or provider/plan error in CI",
    patterns: [
      /Error acquiring the state lock/i,
      /Lock Info:[\s\S]{0,160}ID:/i,
      /Error: Inconsistent dependency lock file/i
    ],
    rootCause:
      "A previous cancelled or crashed CI run left a stale Terraform state lock in DynamoDB/GCS/Blob storage, two pipeline runs executed concurrently against the same workspace without `concurrency` serialization, or `.terraform.lock.hcl` lacks `linux_amd64` provider hashes.",
    verifyCommands: [
      "terraform version",
      "terraform validate"
    ],
    fixSteps: [
      "Verify no other Terraform run is actively applying before releasing a stale lock (`terraform force-unlock <LOCK_ID>`).",
      "For provider lockfile mismatch across macOS/Windows dev machines and Linux CI runners, run `terraform providers lock -platform=linux_amd64 -platform=darwin_arm64 -platform=windows_amd64`."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Add workflow `concurrency: { group: terraform-${{ github.ref }}, cancel-in-progress: false }` so CI never runs concurrent applies or kills an active state lock mid-apply."
    }
  },
  {
    id: "CICD_TEST_OR_BUILD_COMPILATION_FAIL",
    domain: "cicd",
    severity: "medium",
    layer: "CI/CD :: Build / Compilation / Automated Test Stage",
    title: "Compilation, lint, or test suite failure in CI job",
    patterns: [
      /Process completed with exit code [12]\b/i,
      /FAIL\s+\S+\.(test|spec)\.[jt]sx?/i,
      /=== FAIL:|--- FAIL:/,
      /FAILED\s+tests?\/.*::/,
      /error TS\d+:/,
      /SyntaxError:|ModuleNotFoundError:|ImportError:/
    ],
    rootCause:
      "Application build, typecheck, or unit/integration test failed in the clean CI environment. Common root causes: case-sensitive Linux imports (`./MyFile` vs `./myfile` working on Windows/macOS), uncommitted generated files, missing test env vars, or a real code regression.",
    verifyCommands: [
      "git status",
      "gh run view --log-failed"
    ],
    fixSteps: [
      "Inspect the first failing compiler/test line above `Process completed with exit code` (downstream errors are often cascades).",
      "Check file path case sensitivity (`git ls-files`) if builds pass on Windows/macOS locally but fail on Linux CI runners."
    ],
    automation: {
      template: "preflight-gate",
      strategy:
        "Run typecheck, lint, and affected tests in a fast PR check with case-sensitive import linting (`eslint-plugin-import`) before container build stages."
    }
  }
];

/**
 * Match text (logs, events, stderr, YAML diagnostics) against the failure signature catalog.
 */
export function matchFailureSignatures(text, { domain = null } = {}) {
  if (!text || typeof text !== "string") {
    return [];
  }

  const candidates = domain
    ? FAILURE_SIGNATURES.filter((sig) => sig.domain === domain)
    : FAILURE_SIGNATURES;

  const matches = [];
  for (const sig of candidates) {
    const matchedSnippets = [];
    for (const regex of sig.patterns) {
      const m = text.match(regex);
      if (m) {
        matchedSnippets.push(extractEvidenceLines(text, m.index, m[0].length));
      }
    }
    if (matchedSnippets.length > 0) {
      matches.push({
        ...sig,
        confidence: matchedSnippets.length >= 2 ? "high" : "medium-high",
        evidence: Array.from(new Set(matchedSnippets)).slice(0, 3)
      });
    }
  }

  const severityRank = { critical: 3, high: 2, medium: 1, low: 0 };
  matches.sort((a, b) => (severityRank[b.severity] || 0) - (severityRank[a.severity] || 0));
  return matches;
}

function extractEvidenceLines(text, matchIdx, matchLen) {
  const startLineIdx = text.lastIndexOf("\n", matchIdx);
  const endLineIdx = text.indexOf("\n", matchIdx + matchLen);
  const snippet = text
    .slice(startLineIdx === -1 ? 0 : startLineIdx + 1, endLineIdx === -1 ? text.length : endLineIdx)
    .trim();
  return snippet.slice(0, 260);
}

/**
 * Extract high-signal error lines even when an unknown/novel failure occurs.
 */
export function extractGenericErrorLines(text, maxLines = 12) {
  if (!text) return [];
  const lines = text.split(/\r?\n/);
  const hits = [];
  const errRegex =
    /\b(error|fatal|failed|exception|panic|traceback|unhealthy|backoff|denied|forbidden|unauthorized|refused|timed out|oomkilled|exit code [1-9]\d*)\b/i;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    if (errRegex.test(line)) {
      hits.push({ lineNumber: i + 1, text: line.slice(0, 260) });
      if (hits.length >= maxLines) break;
    }
  }
  return hits;
}
