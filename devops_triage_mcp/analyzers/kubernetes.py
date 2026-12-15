"""Triage broken Kubernetes clusters, pods, Services, and manifests."""

from __future__ import annotations

import os
import re

from ..runner import discover_workspace_assets, execute_devops_command
from ..signatures import extract_generic_error_lines, match_failure_signatures
from .automation import generate_automation_blueprint
from .cicd import read_text, rel_to

_BROKEN_STATUS = re.compile(
    r"^(CrashLoopBackOff|OOMKilled|Error|ImagePullBackOff|ErrImagePull|CreateContainerConfigError|CreateContainerError|"
    r"Init:Error|Init:CrashLoopBackOff|Pending|Terminating|Evicted|RunContainerError)$",
    re.I,
)


def triage_kubernetes(
    cwd: str | None = None,
    namespace: str = "default",
    resource: str = "",
    context: str = "",
    logText: str = "",
    manifestPath: str = "",
    collectLive: bool = True,
) -> dict:
    target_dir = os.path.abspath(cwd or os.getcwd())
    diagnostics: list[dict] = []
    chunks: list[str] = [logText] if logText else []
    broken_pods: list[dict] = []
    ctx = ["--context", context] if context else []
    ns = ["-A"] if namespace == "all" else ["-n", namespace]

    def run(args: list[str], timeout_ms: int, record: bool = True) -> dict:
        res = execute_devops_command("kubectl", args, cwd=target_dir, timeout_ms=timeout_ms)
        if record:
            diagnostics.append({"command": res["command"], "ok": res["ok"], "exitCode": res["exitCode"]})
        return res

    # 1. Live cluster & workload inspection
    if collectLive:
        nodes = run([*ctx, "get", "nodes", "-o", "wide"], 10000)
        if not nodes["ok"] and not nodes.get("missingBinary"):
            chunks.append(f"Kubernetes Cluster Connectivity / Auth Error:\n{nodes['stderr']}\n{nodes['stdout']}")
        elif nodes["ok"]:
            chunks.append(f"Nodes:\n{nodes['stdout']}")
            if resource:
                kind_name = resource if "/" in resource else f"pod/{resource}"
                desc = run([*ctx, *ns, "describe", kind_name], 12000)
                chunks.append(f"Describe {kind_name}:\n{desc['stdout']}\n{desc['stderr']}")
                if kind_name.startswith(("pod/", "deployment/")):
                    cur = run([*ctx, *ns, "logs", kind_name, "--tail=120"], 10000)
                    chunks.append(f"Logs ({kind_name}):\n{cur['stdout']}\n{cur['stderr']}")
                    prev = run([*ctx, *ns, "logs", kind_name, "--previous", "--tail=120"], 10000, record=False)
                    if prev["ok"] and prev["stdout"]:
                        diagnostics.append({"command": prev["command"], "ok": prev["ok"], "exitCode": prev["exitCode"]})
                        chunks.append(f"Previous Terminated Container Logs ({kind_name}):\n{prev['stdout']}")
            else:
                # Scan pods, warning events, and zero-endpoint services across the namespace
                pods = run([*ctx, *ns, "get", "pods", "-o", "wide"], 10000)
                if pods["ok"] and pods["stdout"]:
                    broken_pods.extend(p for p in parse_kubectl_pods_table(pods["stdout"], namespace == "all") if p["isBroken"])
                    for bp in broken_pods[:3]:
                        pod_ns = ["-n", bp["namespace"] or namespace]
                        desc = run([*ctx, *pod_ns, "describe", "pod", bp["name"]], 10000)
                        chunks.append(f"Describe pod/{bp['name']}:\n{desc['stdout']}\n{desc['stderr']}")
                        prev = run([*ctx, *pod_ns, "logs", bp["name"], "--previous", "--tail=100"], 8000, record=False)
                        if prev["ok"] and prev["stdout"]:
                            chunks.append(f"Previous crash logs pod/{bp['name']}:\n{prev['stdout']}")
                        else:
                            cur = run([*ctx, *pod_ns, "logs", bp["name"], "--tail=100"], 8000, record=False)
                            if cur["stdout"] or cur["stderr"]:
                                chunks.append(f"Current logs pod/{bp['name']}:\n{cur['stdout']}\n{cur['stderr']}")
                events = run([*ctx, *ns, "get", "events", "--field-selector=type!=Normal", "--sort-by=.lastTimestamp"], 10000)
                if events["stdout"]:
                    chunks.append(f"Warning Events:\n{events['stdout']}")

    # 2. Static audit of manifest YAML (selector/port mismatches, missing limits/probes)
    assets = discover_workspace_assets(target_dir)
    if manifestPath:
        manifest_files = [manifestPath if os.path.isabs(manifestPath) else os.path.join(target_dir, manifestPath)]
    else:
        manifest_files = [
            os.path.join(target_dir, f)
            for f in assets["kubernetes"]
            if re.search(r"\.ya?ml$", f, re.I) and not re.search(r"chart\.yaml$", f, re.I)
        ]
    manifests = [
        {"file": rel_to(mf, target_dir), "content": read_text(mf)} for mf in manifest_files[:12] if os.path.isfile(mf)
    ]
    findings = audit_kubernetes_manifests(manifests)

    # Also parse broken pods from pasted `kubectl get pods` output
    if not broken_pods and logText:
        broken_pods.extend(p for p in parse_kubectl_pods_table(logText, False) if p["isBroken"])

    combined = "\n\n".join([*chunks, *(f["syntheticSignal"] for f in findings if f.get("syntheticSignal"))])
    all_matches = [
        *match_failure_signatures(combined, domain="kubernetes"),
        *match_failure_signatures(combined, domain="docker"),
    ]
    generic = extract_generic_error_lines(combined)
    primary = all_matches[0] if all_matches else None

    detected = resource or (f"pod/{broken_pods[0]['name']}" if broken_pods else extract_resource_from_text(combined)) or None
    service_name = re.sub(r"^(pod|deployment|statefulset|service|svc)/", "", detected or "app", flags=re.I)
    service_name = re.sub(r"-\d+$", "", re.sub(r"-[a-z0-9]{8,10}-[a-z0-9]{5}$", "", service_name))

    first_ns = broken_pods[0]["namespace"] if broken_pods and broken_pods[0]["namespace"] else None
    blueprint = generate_automation_blueprint(
        template=(primary or {}).get("automation", {}).get("template") or "k8s-resilience-manifest",
        serviceName=service_name or "app",
        namespace=first_ns or ("production" if namespace == "all" else namespace),
        failureId=(primary or {}).get("id") or "K8S_WORKLOAD_FAILURE",
    )

    if primary:
        failure_id, severity, title = primary["id"], primary["severity"], primary["title"]
    elif broken_pods:
        bp = broken_pods[0]
        failure_id = f"K8S_POD_{re.sub(r'[^A-Z0-9]+', '_', bp['status'].upper())}"
        severity, title = "high", f"Pod '{bp['name']}' is in state '{bp['status']}' (restarts: {bp['restarts']})"
    elif findings:
        failure_id, severity, title = findings[0].get("code") or "K8S_MANIFEST_MISCONFIGURATION", "medium", findings[0]["issue"]
    elif generic:
        failure_id, severity, title = "K8S_UNCLASSIFIED_ERROR", "high", f"Kubernetes error: {generic[0]['text'][:120]}"
    else:
        failure_id, severity, title = "NO_ACTIVE_FAILURE_DETECTED", "info", "No broken Kubernetes workloads or manifest defects detected"

    public_findings = [{k: v for k, v in f.items() if k != "syntheticSignal"} for f in findings]
    return {
        "domain": "kubernetes",
        "healthy": not primary and not broken_pods and not generic and not findings,
        "where": {
            "context": context or "current-context",
            "namespace": first_ns or namespace,
            "resource": detected,
            "manifestFile": findings[0]["file"] if findings else (manifests[0]["file"] if manifests else None),
            "layer": (primary or {}).get("layer") or (findings[0]["layer"] if findings else "Kubernetes :: Workload & Control Plane"),
        },
        "what": {
            "failureId": failure_id,
            "severity": severity,
            "title": title,
            "brokenPods": broken_pods,
            "evidence": primary["evidence"] if primary else [f"L{e['lineNumber']}: {e['text']}" for e in generic[:5]],
            "secondaryFailures": [{"id": m["id"], "layer": m["layer"], "title": m["title"]} for m in all_matches[1:4]],
            "staticConfigIssues": public_findings,
        },
        "rootCause": {
            "explanation": (primary or {}).get("rootCause")
            or (
                " | ".join(f"{f['file']}: {f['issue']}" for f in findings)
                if findings
                else "No active Kubernetes failure signature or broken pod state was detected."
            ),
            "confidence": (primary or {}).get("confidence") or ("high" if findings else "low"),
            "verifyCommands": (primary or {}).get("verifyCommands")
            or [
                f"kubectl get pods -n {namespace}",
                f"kubectl get events -n {namespace} --sort-by=.lastTimestamp",
                f"kubectl get svc,endpoints -n {namespace}",
            ],
        },
        "remediation": {
            "immediateSteps": (primary or {}).get("fixSteps")
            or (
                [f["fix"] for f in findings]
                if findings
                else [
                    "Pass `logText` (`kubectl describe pod`, `kubectl get events`, or `kubectl logs`), `manifestPath`, "
                    "or connect kubeconfig to inspect live cluster resources."
                ]
            )
        },
        "automation": {
            "strategy": (primary or {}).get("automation", {}).get("strategy")
            or "Enforce probes, memory limits + runtime heap caps, PodDisruptionBudgets, and automated rollout "
            "verification + rollback in CI/CD.",
            "blueprint": blueprint,
        },
        "diagnosticsExecuted": diagnostics,
    }


def parse_kubectl_pods_table(text: str, has_namespace_col: bool) -> list[dict]:
    pods = []
    offset = 1 if has_namespace_col else 0
    for line in re.split(r"\r?\n", text):
        trimmed = line.strip()
        if not trimmed or re.match(r"^NAMESPACE\s+NAME|^NAME\s+READY", trimmed, re.I):
            continue
        cols = trimmed.split()
        if len(cols) < 4 + offset:
            continue
        ready = cols[1 + offset]
        if not re.match(r"^\d+/\d+$", ready):
            continue
        status = cols[2 + offset]
        restarts_match = re.match(r"^\d+", cols[3 + offset])
        ready_count, total_count = (int(n) for n in ready.split("/"))
        pods.append(
            {
                "namespace": cols[0] if has_namespace_col else None,
                "name": cols[offset],
                "ready": ready,
                "status": status,
                "restarts": int(restarts_match.group(0)) if restarts_match else 0,
                "isBroken": bool(_BROKEN_STATUS.match(status)) or (status == "Running" and ready_count < total_count),
            }
        )
    return pods


def extract_resource_from_text(text: str) -> str | None:
    m = (
        re.search(r"^Name:\s*(\S+)", text, re.M)
        or re.search(r"\bpod/([a-z0-9][-a-z0-9.]*)", text, re.I)
        or re.search(r"\bdeployment(?:\.apps)?/([a-z0-9][-a-z0-9.]*)", text, re.I)
    )
    return m.group(1) if m else None


def _indented_key_values(doc: str, block_regex: str) -> dict:
    """Read the first-level `key: value` pairs of an indented YAML block (no YAML library needed)."""
    m = re.search(block_regex, doc)
    if not m:
        return {}
    lines = [line for line in re.split(r"\r?\n", m.group(1)) if line]
    if not lines:
        return {}
    base = len(re.match(r"^[ \t]*", lines[0]).group(0))
    values = {}
    for line in lines:
        if len(re.match(r"^[ \t]*", line).group(0)) != base:
            continue
        kv = re.match(r"^([A-Za-z0-9_./-]+):\s*[\"']?([^\"'#\s]+)[\"']?", line.strip())
        if kv:
            values[kv.group(1)] = kv.group(2)
    return values


def audit_kubernetes_manifests(files: list[dict]) -> list[dict]:
    """Multi-doc manifest audit: cross-resource selector/port mismatches and missing reliability settings."""
    findings: list[dict] = []
    workloads: list[dict] = []
    services: list[dict] = []

    for entry in files:
        file, content = entry["file"], entry["content"]
        for doc in re.split(r"^---\s*$", content, flags=re.M):
            kind_match = re.search(r"^kind:\s*(\S+)", doc, re.M)
            name_match = re.search(r"^metadata:\s*\r?\n(?:[ \t]+.*\r?\n)*?[ \t]+name:\s*(\S+)", doc, re.M)
            if not kind_match or not name_match:
                continue
            kind, name = kind_match.group(1).strip(), name_match.group(1).strip()

            if kind in ("Deployment", "StatefulSet", "DaemonSet"):
                workloads.append(
                    {
                        "file": file,
                        "kind": kind,
                        "name": name,
                        "labels": _indented_key_values(
                            doc, r"template:\s*\r?\n[\s\S]*?labels:\s*\r?\n((?:[ \t]+\S+:\s*\S+\s*\r?\n?)+)"
                        ),
                        "containerPorts": [int(p) for p in re.findall(r"containerPort:\s*(\d+)", doc)],
                        "namedPorts": [
                            m.group(1) for m in re.finditer(r"-\s*name:\s*([a-z0-9-]+)\s*\r?\n\s*containerPort:\s*(\d+)", doc, re.I)
                        ],
                    }
                )
                if not re.search(r"\bresources:\s*\r?\n[\s\S]*?\blimits:", doc, re.M):
                    findings.append(
                        {
                            "code": "K8S_MISSING_RESOURCE_LIMITS",
                            "file": file,
                            "layer": "Kubernetes :: Pod Resource Management",
                            "issue": f"{kind} '{name}' defines no container `resources.limits`, risking noisy-neighbor node "
                            "MemoryPressure or unscheduled bursts.",
                            "fix": "Add `resources.requests` and `resources.limits.memory` on every container.",
                        }
                    )
                if not re.search(r"\breadinessProbe:", doc, re.M):
                    findings.append(
                        {
                            "code": "K8S_MISSING_READINESS_PROBE",
                            "file": file,
                            "layer": "Kubernetes :: Kubelet Health Probes",
                            "issue": f"{kind} '{name}' lacks a `readinessProbe`; Service traffic will route to pods before "
                            "initialization finishes.",
                            "fix": "Add a `readinessProbe` (and `startupProbe` for slow-starting apps).",
                        }
                    )
            elif kind == "Service":
                services.append(
                    {
                        "file": file,
                        "name": name,
                        "selector": _indented_key_values(doc, r"selector:\s*\r?\n((?:[ \t]+[A-Za-z0-9_./-]+:\s*\S+\s*\r?\n?)+)"),
                        "targetPorts": re.findall(r"targetPort:\s*([A-Za-z0-9-]+)", doc),
                    }
                )

    # Cross-check Service selectors and targetPorts against workloads
    if workloads:
        for svc in services:
            selector = list(svc["selector"].items())
            if not selector:
                continue
            workload = next((w for w in workloads if all(w["labels"].get(k) == v for k, v in selector)), None)
            if not workload:
                selector_str = ",".join(f"{k}={v}" for k, v in selector)
                findings.append(
                    {
                        "code": "K8S_SERVICE_SELECTOR_MISMATCH",
                        "file": svc["file"],
                        "layer": "Kubernetes :: Service Discovery / Endpoints & Label Selectors",
                        "issue": f"Service '{svc['name']}' selector ({selector_str}) does not match pod template labels on any "
                        "Deployment/StatefulSet in workspace, resulting in 0 Endpoints (502/503).",
                        "fix": f"Align `Service.spec.selector` in {svc['file']} with `spec.template.metadata.labels` on the "
                        "target workload.",
                        "syntheticSignal": "Endpoints: <none>",
                    }
                )
                continue
            for tp in svc["targetPorts"]:
                numeric = int(tp) if tp.isdigit() else None
                matches_port = numeric in workload["containerPorts"] if numeric else tp in workload["namedPorts"]
                if not matches_port and (workload["containerPorts"] or workload["namedPorts"]):
                    ports = ", ".join(str(p) for p in workload["containerPorts"])
                    target = workload["containerPorts"][0] if workload["containerPorts"] else "match containerPort"
                    findings.append(
                        {
                            "code": "K8S_SERVICE_TARGETPORT_MISMATCH",
                            "file": svc["file"],
                            "layer": "Kubernetes :: Service Discovery / Port Mapping",
                            "issue": f"Service '{svc['name']}' routes to `targetPort: {tp}`, but {workload['kind']} "
                            f"'{workload['name']}' exposes containerPort [{ports}].",
                            "fix": f"Update `targetPort` on Service '{svc['name']}' to {target}.",
                        }
                    )
    return findings
