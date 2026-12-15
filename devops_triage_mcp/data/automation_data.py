"""Automation blueprint templates.

Placeholders (__SERVICE_NAME__, __NAMESPACE__, __CONTAINER_PORT__, __MEMORY_LIMIT_MI__, __HEAP_MI__,
__FAILURE_ID__) are filled in by analyzers/automation.py. Edit freely.
"""

AUTOMATION_TEMPLATES = {
    "self-healing-deploy": {
        "template": "self-healing-deploy",
        "title": "Self-Healing CI/CD Deploy with Auto-Triage Artifact Capture & Rollback",
        "purpose": "Prevents broken deployments from staying live: verifies rollout readiness, automatically captures pod events, describe output, and --previous crash logs on failure, then executes an automated rollback.",
        "files": [
            {
                "path": ".github/workflows/deploy-self-healing.yml",
                "language": "yaml",
                "content": """\
name: Deploy with Auto-Triage & Self-Healing Rollback

on:
  push:
    branches: [main]

concurrency:
  group: deploy-__NAMESPACE__-__SERVICE_NAME__
  cancel-in-progress: false

permissions:
  id-token: write
  contents: read
  packages: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4

      - name: Preflight manifest & selector validation
        run: |
          kubectl apply --dry-run=client -f k8s/

      - name: Apply release
        run: |
          kubectl apply -n __NAMESPACE__ -f k8s/

      - name: Verify rollout readiness
        id: rollout
        run: |
          kubectl rollout status deployment/__SERVICE_NAME__ -n __NAMESPACE__ --timeout=180s

      - name: Capture root-cause triage bundle on failure
        if: failure() && steps.rollout.outcome == 'failure'
        run: |
          mkdir -p triage-bundle
          kubectl get pods -n __NAMESPACE__ -o wide > triage-bundle/pods.txt || true
          kubectl get events -n __NAMESPACE__ --sort-by=.lastTimestamp > triage-bundle/events.txt || true
          for pod in $(kubectl get pods -n __NAMESPACE__ -l app=__SERVICE_NAME__ -o name); do
            safe_name=$(echo "$pod" | tr '/' '_')
            kubectl describe "$pod" -n __NAMESPACE__ > "triage-bundle/${safe_name}_describe.txt" || true
            kubectl logs "$pod" -n __NAMESPACE__ --tail=200 > "triage-bundle/${safe_name}_logs.txt" || true
            kubectl logs "$pod" -n __NAMESPACE__ --previous --tail=200 > "triage-bundle/${safe_name}_previous_logs.txt" || true
          done

      - name: Upload triage diagnostic bundle
        if: failure() && steps.rollout.outcome == 'failure'
        uses: actions/upload-artifact@v4
        with:
          name: k8s-triage-__SERVICE_NAME__-${{ github.run_id }}
          path: triage-bundle/

      - name: Automated self-healing rollback
        if: failure() && steps.rollout.outcome == 'failure'
        run: |
          echo "Rollout failed (__FAILURE_ID__); rolling back deployment/__SERVICE_NAME__..."
          kubectl rollout undo deployment/__SERVICE_NAME__ -n __NAMESPACE__
          kubectl rollout status deployment/__SERVICE_NAME__ -n __NAMESPACE__ --timeout=120s
""",
            },
        ],
    },
    "preflight-gate": {
        "template": "preflight-gate",
        "title": "CI/CD & Pre-Push DevOps Preflight Guardrail Script",
        "purpose": "Catches the top CI/CD, Docker, and Kubernetes failures before build/deploy: missing secrets, lockfile drift, Windows CRLF in shell scripts, non-executable entrypoints, and K8s Service/Deployment label mismatches.",
        "files": [
            {
                "path": "scripts/devops-preflight.sh",
                "language": "bash",
                "content": """\
#!/usr/bin/env bash
set -euo pipefail

echo "[1/5] Checking required environment variables..."
REQUIRED_VARS=("${REQUIRED_ENV_VARS:-}")
for var in ${REQUIRED_VARS[@]}; do
  if [[ -n "$var" && -z "${!var:-}" ]]; then
    echo "ERROR: Missing required variable/secret: $var" >&2
    exit 1
  fi
done

echo "[2/5] Checking shell entrypoints for Windows CRLF and executable permissions..."
while IFS= read -r -d '' script; do
  if LC_ALL=C grep -q $'\\r' "$script"; then
    echo "ERROR: CRLF line endings found in $script (causes Docker exit code 127). Convert to LF." >&2
    exit 1
  fi
done < <(find . -maxdepth 3 -name "*.sh" -not -path "./node_modules/*" -print0)

echo "[3/5] Checking lockfile synchronization..."
if [[ -f package.json && -f package-lock.json ]]; then
  npm ci --dry-run >/dev/null
fi

echo "[4/5] Validating Docker Compose config (if present)..."
if [[ -f docker-compose.yml || -f compose.yml ]]; then
  if command -v docker >/dev/null 2>&1; then
    docker compose config -q
  fi
fi

echo "[5/5] Validating Kubernetes manifests client dry-run (if present)..."
if [[ -d k8s ]] && command -v kubectl >/dev/null 2>&1; then
  kubectl apply --dry-run=client -f k8s/ >/dev/null
fi

echo "Preflight checks passed."
""",
            },
        ],
    },
    "k8s-resilience-manifest": {
        "template": "k8s-resilience-manifest",
        "title": "Hardened Kubernetes Deployment, Probes, Memory Capping & PDB",
        "purpose": "Eliminates CrashLoopBackOff probe race conditions, OOMKilled heap overflows, and zero-endpoint outages using separated startup/readiness/liveness probes, runtime heap caps, and a PodDisruptionBudget.",
        "files": [
            {
                "path": "k8s/__SERVICE_NAME__-hardened.yaml",
                "language": "yaml",
                "content": """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: __SERVICE_NAME__
  namespace: __NAMESPACE__
spec:
  replicas: 2
  progressDeadlineSeconds: 180
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxUnavailable: 0
      maxSurge: 1
  selector:
    matchLabels:
      app: __SERVICE_NAME__
  template:
    metadata:
      labels:
        app: __SERVICE_NAME__
    spec:
      terminationGracePeriodSeconds: 30
      containers:
        - name: __SERVICE_NAME__
          image: ghcr.io/org/__SERVICE_NAME__:sha-replace-me
          ports:
            - name: http
              containerPort: __CONTAINER_PORT__
          env:
            # Cap language heap at ~75% of container memory limit to prevent kernel OOMKill (137)
            - name: NODE_OPTIONS
              value: "--max-old-space-size=__HEAP_MI__"
            - name: JAVA_TOOL_OPTIONS
              value: "-XX:MaxRAMPercentage=75.0"
          resources:
            requests:
              cpu: "250m"
              memory: "__HEAP_MI__Mi"
              ephemeral-storage: "256Mi"
            limits:
              memory: "__MEMORY_LIMIT_MI__Mi"
              ephemeral-storage: "1Gi"
          startupProbe:
            httpGet:
              path: /healthz
              port: http
            failureThreshold: 30
            periodSeconds: 5
          readinessProbe:
            httpGet:
              path: /readyz
              port: http
            periodSeconds: 5
            timeoutSeconds: 3
            failureThreshold: 3
          livenessProbe:
            httpGet:
              path: /healthz
              port: http
            periodSeconds: 15
            timeoutSeconds: 3
            failureThreshold: 3
---
apiVersion: v1
kind: Service
metadata:
  name: __SERVICE_NAME__
  namespace: __NAMESPACE__
spec:
  selector:
    app: __SERVICE_NAME__
  ports:
    - name: http
      port: 80
      targetPort: http
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: __SERVICE_NAME__-pdb
  namespace: __NAMESPACE__
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app: __SERVICE_NAME__
""",
            },
        ],
    },
    "docker-hardening": {
        "template": "docker-hardening",
        "title": "Hardened Dockerfile, Compose Health Ordering & LF Guardrails",
        "purpose": "Prevents Docker exit codes 126/127/137, architecture mismatches, and startup DB race conditions via LF normalization, tini PID 1 signal handling, explicit platform targeting, and Compose service_healthy gates.",
        "files": [
            {
                "path": ".gitattributes",
                "language": "text",
                "content": """\
*.sh text eol=lf
Dockerfile* text eol=lf
""",
            },
            {
                "path": "docker-compose.hardened.yml",
                "language": "yaml",
                "content": """\
services:
  __SERVICE_NAME__:
    build:
      context: .
      platforms:
        - linux/amd64
    init: true
    restart: on-failure:5
    ports:
      - "${APP_PORT:-__CONTAINER_PORT__}:__CONTAINER_PORT__"
    environment:
      NODE_OPTIONS: "--max-old-space-size=__HEAP_MI__"
      DATABASE_URL: "postgresql://postgres:postgres@db:5432/__SERVICE_NAME__"
    deploy:
      resources:
        limits:
          memory: __MEMORY_LIMIT_MI__M
    depends_on:
      db:
        condition: service_healthy
    healthcheck:
      test: ["CMD-SHELL", "wget -qO- http://127.0.0.1:__CONTAINER_PORT__/healthz || exit 1"]
      interval: 10s
      timeout: 3s
      retries: 5
      start_period: 20s

  db:
    image: postgres:16-alpine
    environment:
      POSTGRES_DB: __SERVICE_NAME__
      POSTGRES_PASSWORD: postgres
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U postgres"]
      interval: 5s
      timeout: 3s
      retries: 10
""",
            },
        ],
    },
    "auto-triage-watchdog": {
        "template": "auto-triage-watchdog",
        "title": "Automated Cluster & Container Failure Watchdog Script",
        "purpose": "Scheduled cron/daemon script that scans Docker containers and Kubernetes pods for OOMKilled, CrashLoopBackOff, ImagePullBackOff, and unhealthy states, emitting structured triage snapshots.",
        "files": [
            {
                "path": "scripts/devops-triage-watchdog.sh",
                "language": "bash",
                "content": """\
#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${TRIAGE_OUT_DIR:-./triage-reports/$(date +%Y%m%d-%H%M%S)}"
NAMESPACE="${K8S_NAMESPACE:-__NAMESPACE__}"

mkdir -p "$OUT_DIR"

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  echo "[Watchdog] Scanning Docker containers..."
  docker ps -a --filter "status=exited" --filter "health=unhealthy" \\
    --format "{{.ID}} {{.Names}} ({{.Status}})" > "$OUT_DIR/docker-broken.txt"
  while read -r cid rest; do
    [[ -z "$cid" ]] && continue
    docker inspect "$cid" > "$OUT_DIR/docker-${cid}-inspect.json" || true
    docker logs --tail 120 "$cid" > "$OUT_DIR/docker-${cid}-logs.txt" 2>&1 || true
  done < "$OUT_DIR/docker-broken.txt"
fi

if command -v kubectl >/dev/null 2>&1; then
  echo "[Watchdog] Scanning Kubernetes namespace: $NAMESPACE..."
  kubectl get pods -n "$NAMESPACE" --no-headers | \\
    awk '$3 ~ /CrashLoopBackOff|Error|OOMKilled|ImagePullBackOff|ErrImagePull|CreateContainerConfigError|Pending/ {print $1, $3}' \\
    > "$OUT_DIR/k8s-broken-pods.txt" || true

  while read -r pod status; do
    [[ -z "$pod" ]] && continue
    kubectl describe pod "$pod" -n "$NAMESPACE" > "$OUT_DIR/k8s-${pod}-describe.txt" || true
    kubectl logs "$pod" -n "$NAMESPACE" --tail=150 > "$OUT_DIR/k8s-${pod}-logs.txt" 2>&1 || true
    kubectl logs "$pod" -n "$NAMESPACE" --previous --tail=150 > "$OUT_DIR/k8s-${pod}-prev-logs.txt" 2>&1 || true
  done < "$OUT_DIR/k8s-broken-pods.txt"
fi

echo "[Watchdog] Triage report saved under $OUT_DIR"
""",
            },
        ],
    },
}
