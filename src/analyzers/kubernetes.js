import fs from "node:fs";
import path from "node:path";
import { discoverWorkspaceAssets, executeDevOpsCommand } from "../exec/runner.js";
import { extractGenericErrorLines, matchFailureSignatures } from "../signatures/knowledge-base.js";
import { generateAutomationBlueprint } from "./automation.js";

/**
 * Triage broken Kubernetes clusters, nodes, pods, deployments, services, and YAML manifests.
 */
export async function triageKubernetes({
  cwd = process.cwd(),
  namespace = "default",
  resource = "",
  context = "",
  logText = "",
  manifestPath = "",
  collectLive = true
} = {}) {
  const targetDir = path.resolve(cwd);
  const diagnosticsExecuted = [];
  const rawChunks = [];
  const brokenPods = [];
  const ctxArgs = context ? ["--context", context] : [];
  const nsArgs = namespace === "all" ? ["-A"] : ["-n", namespace];

  if (logText) {
    rawChunks.push(logText);
  }

  // 1. Live cluster & workload inspection
  if (collectLive) {
    const nodesRes = await executeDevOpsCommand(
      "kubectl",
      [...ctxArgs, "get", "nodes", "-o", "wide"],
      { cwd: targetDir, timeoutMs: 10000 }
    );
    diagnosticsExecuted.push({
      command: nodesRes.command,
      ok: nodesRes.ok,
      exitCode: nodesRes.exitCode
    });

    if (!nodesRes.ok && !nodesRes.missingBinary) {
      rawChunks.push(`Kubernetes Cluster Connectivity / Auth Error:\n${nodesRes.stderr}\n${nodesRes.stdout}`);
    } else if (nodesRes.ok) {
      rawChunks.push(`Nodes:\n${nodesRes.stdout}`);

      if (resource) {
        const resKindAndName = resource.includes("/") ? resource : `pod/${resource}`;
        const descRes = await executeDevOpsCommand(
          "kubectl",
          [...ctxArgs, ...nsArgs, "describe", resKindAndName],
          { cwd: targetDir, timeoutMs: 12000 }
        );
        diagnosticsExecuted.push({
          command: descRes.command,
          ok: descRes.ok,
          exitCode: descRes.exitCode
        });
        rawChunks.push(`Describe ${resKindAndName}:\n${descRes.stdout}\n${descRes.stderr}`);

        if (resKindAndName.startsWith("pod/") || resKindAndName.startsWith("deployment/")) {
          const curLogs = await executeDevOpsCommand(
            "kubectl",
            [...ctxArgs, ...nsArgs, "logs", resKindAndName, "--tail=120"],
            { cwd: targetDir, timeoutMs: 10000 }
          );
          diagnosticsExecuted.push({
            command: curLogs.command,
            ok: curLogs.ok,
            exitCode: curLogs.exitCode
          });
          rawChunks.push(`Logs (${resKindAndName}):\n${curLogs.stdout}\n${curLogs.stderr}`);

          const prevLogs = await executeDevOpsCommand(
            "kubectl",
            [...ctxArgs, ...nsArgs, "logs", resKindAndName, "--previous", "--tail=120"],
            { cwd: targetDir, timeoutMs: 10000 }
          );
          if (prevLogs.ok && prevLogs.stdout) {
            diagnosticsExecuted.push({
              command: prevLogs.command,
              ok: prevLogs.ok,
              exitCode: prevLogs.exitCode
            });
            rawChunks.push(`Previous Terminated Container Logs (${resKindAndName}):\n${prevLogs.stdout}`);
          }
        }
      } else {
        // Scan pods, warning events, and zero-endpoint services across namespace
        const podsRes = await executeDevOpsCommand(
          "kubectl",
          [...ctxArgs, ...nsArgs, "get", "pods", "-o", "wide"],
          { cwd: targetDir, timeoutMs: 10000 }
        );
        diagnosticsExecuted.push({
          command: podsRes.command,
          ok: podsRes.ok,
          exitCode: podsRes.exitCode
        });

        if (podsRes.ok && podsRes.stdout) {
          const parsedPods = parseKubectlPodsTable(podsRes.stdout, namespace === "all");
          for (const p of parsedPods) {
            if (p.isBroken) {
              brokenPods.push(p);
            }
          }

          for (const bp of brokenPods.slice(0, 3)) {
            const podNsFlag = ["-n", bp.namespace || namespace];
            const desc = await executeDevOpsCommand(
              "kubectl",
              [...ctxArgs, ...podNsFlag, "describe", "pod", bp.name],
              { cwd: targetDir, timeoutMs: 10000 }
            );
            diagnosticsExecuted.push({ command: desc.command, ok: desc.ok, exitCode: desc.exitCode });
            rawChunks.push(`Describe pod/${bp.name}:\n${desc.stdout}\n${desc.stderr}`);

            const prev = await executeDevOpsCommand(
              "kubectl",
              [...ctxArgs, ...podNsFlag, "logs", bp.name, "--previous", "--tail=100"],
              { cwd: targetDir, timeoutMs: 8000 }
            );
            if (prev.ok && prev.stdout) {
              rawChunks.push(`Previous crash logs pod/${bp.name}:\n${prev.stdout}`);
            } else {
              const cur = await executeDevOpsCommand(
                "kubectl",
                [...ctxArgs, ...podNsFlag, "logs", bp.name, "--tail=100"],
                { cwd: targetDir, timeoutMs: 8000 }
              );
              if (cur.stdout || cur.stderr) {
                rawChunks.push(`Current logs pod/${bp.name}:\n${cur.stdout}\n${cur.stderr}`);
              }
            }
          }
        }

        const eventsRes = await executeDevOpsCommand(
          "kubectl",
          [...ctxArgs, ...nsArgs, "get", "events", "--field-selector=type!=Normal", "--sort-by=.lastTimestamp"],
          { cwd: targetDir, timeoutMs: 10000 }
        );
        diagnosticsExecuted.push({
          command: eventsRes.command,
          ok: eventsRes.ok,
          exitCode: eventsRes.exitCode
        });
        if (eventsRes.stdout) {
          rawChunks.push(`Warning Events:\n${eventsRes.stdout}`);
        }
      }
    }
  }

  // 2. Static audit of Kubernetes manifest YAML files (selector/port mismatches, missing limits/probes)
  const assets = discoverWorkspaceAssets(targetDir);
  const manifestFiles = manifestPath
    ? [path.isAbsolute(manifestPath) ? manifestPath : path.join(targetDir, manifestPath)]
    : assets.kubernetes
        .filter((f) => /\.(ya?ml)$/i.test(f) && !/chart\.yaml$/i.test(f))
        .map((f) => path.join(targetDir, f));

  const manifestTexts = [];
  for (const mf of manifestFiles.slice(0, 12)) {
    if (fs.existsSync(mf) && fs.statSync(mf).isFile()) {
      manifestTexts.push({
        file: path.relative(targetDir, mf) || path.basename(mf),
        content: fs.readFileSync(mf, "utf8")
      });
    }
  }
  const staticFindings = auditKubernetesManifests(manifestTexts);

  // Also parse broken pods from pasted `kubectl get pods` output if provided via logText
  if (brokenPods.length === 0 && logText) {
    for (const p of parseKubectlPodsTable(logText, false)) {
      if (p.isBroken) brokenPods.push(p);
    }
  }

  const combinedText = [
    ...rawChunks,
    ...staticFindings.filter((f) => f.syntheticSignal).map((f) => f.syntheticSignal)
  ].join("\n\n");

  const matches = matchFailureSignatures(combinedText, { domain: "kubernetes" });
  const dockerCrossMatches = matchFailureSignatures(combinedText, { domain: "docker" });
  const allMatches = [...matches, ...dockerCrossMatches];
  const genericErrors = extractGenericErrorLines(combinedText);
  const primary = allMatches[0] || null;

  const detectedResource =
    resource ||
    (brokenPods[0] ? `pod/${brokenPods[0].name}` : extractResourceFromText(combinedText)) ||
    null;

  const cleanServiceName = (detectedResource || "app")
    .replace(/^(pod|deployment|statefulset|service|svc)\//i, "")
    .replace(/-[a-z0-9]{8,10}-[a-z0-9]{5}$/, "")
    .replace(/-\d+$/, "");

  const automationBlueprint = generateAutomationBlueprint({
    template: primary?.automation?.template || "k8s-resilience-manifest",
    serviceName: cleanServiceName || "app",
    namespace: brokenPods[0]?.namespace || (namespace === "all" ? "production" : namespace),
    failureId: primary?.id || "K8S_WORKLOAD_FAILURE"
  });

  return {
    domain: "kubernetes",
    healthy: !primary && brokenPods.length === 0 && genericErrors.length === 0 && staticFindings.length === 0,
    where: {
      context: context || "current-context",
      namespace: brokenPods[0]?.namespace || namespace,
      resource: detectedResource,
      manifestFile: staticFindings[0]?.file || (manifestTexts[0]?.file ?? null),
      layer:
        primary?.layer ||
        staticFindings[0]?.layer ||
        "Kubernetes :: Workload & Control Plane"
    },
    what: {
      failureId:
        primary?.id ||
        (brokenPods.length > 0
          ? `K8S_POD_${brokenPods[0].status.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}`
          : staticFindings.length > 0
            ? staticFindings[0].code || "K8S_MANIFEST_MISCONFIGURATION"
            : genericErrors.length > 0
              ? "K8S_UNCLASSIFIED_ERROR"
              : "NO_ACTIVE_FAILURE_DETECTED"),
      severity:
        primary?.severity ||
        (brokenPods.length > 0 || genericErrors.length > 0
          ? "high"
          : staticFindings.length > 0
            ? "medium"
            : "info"),
      title:
        primary?.title ||
        (brokenPods.length > 0
          ? `Pod '${brokenPods[0].name}' is in state '${brokenPods[0].status}' (restarts: ${brokenPods[0].restarts})`
          : staticFindings.length > 0
            ? staticFindings[0].issue
            : genericErrors.length > 0
              ? `Kubernetes error: ${genericErrors[0].text.slice(0, 120)}`
              : "No broken Kubernetes workloads or manifest defects detected"),
      brokenPods,
      evidence: primary?.evidence || genericErrors.slice(0, 5).map((e) => `L${e.lineNumber}: ${e.text}`),
      secondaryFailures: allMatches.slice(1, 4).map((m) => ({
        id: m.id,
        layer: m.layer,
        title: m.title
      })),
      staticConfigIssues: staticFindings.map(({ syntheticSignal, ...rest }) => rest)
    },
    rootCause: {
      explanation:
        primary?.rootCause ||
        (staticFindings.length > 0
          ? staticFindings.map((f) => `${f.file}: ${f.issue}`).join(" | ")
          : "No active Kubernetes failure signature or broken pod state was detected."),
      confidence: primary?.confidence || (staticFindings.length > 0 ? "high" : "low"),
      verifyCommands: primary?.verifyCommands || [
        `kubectl get pods -n ${namespace}`,
        `kubectl get events -n ${namespace} --sort-by=.lastTimestamp`,
        `kubectl get svc,endpoints -n ${namespace}`
      ]
    },
    remediation: {
      immediateSteps:
        primary?.fixSteps ||
        (staticFindings.length > 0
          ? staticFindings.map((f) => f.fix)
          : ["Pass `logText` (`kubectl describe pod`, `kubectl get events`, or `kubectl logs`), `manifestPath`, or connect kubeconfig to inspect live cluster resources."])
    },
    automation: {
      strategy:
        primary?.automation?.strategy ||
        "Enforce probes, memory limits + runtime heap caps, PodDisruptionBudgets, and automated rollout verification + rollback in CI/CD.",
      blueprint: automationBlueprint
    },
    diagnosticsExecuted
  };
}

function parseKubectlPodsTable(text, hasNamespaceCol) {
  const pods = [];
  const lines = text.split(/\r?\n/);
  const brokenRegex =
    /^(CrashLoopBackOff|OOMKilled|Error|ImagePullBackOff|ErrImagePull|CreateContainerConfigError|CreateContainerError|Init:Error|Init:CrashLoopBackOff|Pending|Terminating|Evicted|RunContainerError)$/i;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || /^NAMESPACE\s+NAME|^NAME\s+READY/i.test(trimmed)) continue;
    const cols = trimmed.split(/\s+/);
    const offset = hasNamespaceCol ? 1 : 0;
    if (cols.length < 4 + offset) continue;

    const readyCol = cols[1 + offset];
    if (!/^\d+\/\d+$/.test(readyCol)) continue;

    const ns = hasNamespaceCol ? cols[0] : null;
    const name = cols[0 + offset];
    const status = cols[2 + offset];
    const restarts = Number.parseInt(cols[3 + offset], 10) || 0;
    const [readyCount, totalCount] = readyCol.split("/").map((n) => Number.parseInt(n, 10));

    const isBroken =
      brokenRegex.test(status) ||
      (status === "Running" && readyCount < totalCount);

    pods.push({
      namespace: ns,
      name,
      ready: readyCol,
      status,
      restarts,
      isBroken
    });
  }
  return pods;
}

function extractResourceFromText(text) {
  const m =
    text.match(/^Name:\s*(\S+)/m) ||
    text.match(/\bpod\/([a-z0-9][-a-z0-9.]*)/i) ||
    text.match(/\bdeployment(?:\.apps)?\/([a-z0-9][-a-z0-9.]*)/i);
  return m ? m[1] : null;
}

/**
 * Lightweight multi-doc Kubernetes YAML auditor detecting cross-resource selector/port mismatches
 * and missing production reliability settings without external YAML libraries.
 */
function auditKubernetesManifests(files) {
  const findings = [];
  const workloads = [];
  const services = [];

  for (const { file, content } of files) {
    const docs = content.split(/^---\s*$/m);
    for (const doc of docs) {
      const kindMatch = doc.match(/^kind:\s*(\S+)/m);
      const nameMatch = doc.match(/^metadata:\s*\r?\n(?:[ \t]+.*\r?\n)*?[ \t]+name:\s*(\S+)/m);
      if (!kindMatch || !nameMatch) continue;

      const kind = kindMatch[1].trim();
      const name = nameMatch[1].trim();

      if (kind === "Deployment" || kind === "StatefulSet" || kind === "DaemonSet") {
        const containerPorts = Array.from(doc.matchAll(/containerPort:\s*(\d+)/g)).map((m) =>
          Number.parseInt(m[1], 10)
        );
        const namedPorts = Array.from(
          doc.matchAll(/-\s*name:\s*([a-z0-9-]+)\s*\r?\n\s*containerPort:\s*(\d+)/gi)
        ).map((m) => m[1]);
        const labels = extractIndentedKeyValues(doc, /template:\s*\r?\n[\s\S]*?labels:\s*\r?\n((?:[ \t]+\S+:\s*\S+\s*\r?\n?)+)/);

        workloads.push({ file, kind, name, labels, containerPorts, namedPorts });

        if (!/\bresources:\s*\r?\n[\s\S]*?\blimits:/m.test(doc)) {
          findings.push({
            code: "K8S_MISSING_RESOURCE_LIMITS",
            file,
            layer: "Kubernetes :: Pod Resource Management",
            issue: `${kind} '${name}' defines no container \`resources.limits\`, risking noisy-neighbor node MemoryPressure or unscheduled bursts.`,
            fix: "Add `resources.requests` and `resources.limits.memory` on every container."
          });
        }
        if (!/\breadinessProbe:/m.test(doc)) {
          findings.push({
            code: "K8S_MISSING_READINESS_PROBE",
            file,
            layer: "Kubernetes :: Kubelet Health Probes",
            issue: `${kind} '${name}' lacks a \`readinessProbe\`; Service traffic will route to pods before initialization finishes.`,
            fix: "Add a `readinessProbe` (and `startupProbe` for slow-starting apps)."
          });
        }
      } else if (kind === "Service") {
        const selector = extractIndentedKeyValues(doc, /selector:\s*\r?\n((?:[ \t]+[A-Za-z0-9_./-]+:\s*\S+\s*\r?\n?)+)/);
        const targetPorts = Array.from(doc.matchAll(/targetPort:\s*([A-Za-z0-9-]+)/g)).map((m) => m[1]);
        services.push({ file, name, selector, targetPorts });
      }
    }
  }

  // Cross-check Service selectors and targetPorts against Workloads
  if (workloads.length > 0) {
    for (const svc of services) {
      const selectorEntries = Object.entries(svc.selector);
      if (selectorEntries.length === 0) continue;

      const matchingWorkload = workloads.find((w) =>
        selectorEntries.every(([k, v]) => w.labels[k] === v)
      );

      if (!matchingWorkload) {
        const selectorStr = selectorEntries.map(([k, v]) => `${k}=${v}`).join(",");
        findings.push({
          code: "K8S_SERVICE_SELECTOR_MISMATCH",
          file: svc.file,
          layer: "Kubernetes :: Service Discovery / Endpoints & Label Selectors",
          issue: `Service '${svc.name}' selector (${selectorStr}) does not match pod template labels on any Deployment/StatefulSet in workspace, resulting in 0 Endpoints (502/503).`,
          fix: `Align \`Service.spec.selector\` in ${svc.file} with \`spec.template.metadata.labels\` on the target workload.`,
          syntheticSignal: "Endpoints: <none>"
        });
      } else {
        for (const tp of svc.targetPorts) {
          const numericTp = /^\d+$/.test(tp) ? Number.parseInt(tp, 10) : null;
          const matchesPort = numericTp
            ? matchingWorkload.containerPorts.includes(numericTp)
            : matchingWorkload.namedPorts.includes(tp);
          if (
            !matchesPort &&
            (matchingWorkload.containerPorts.length > 0 || matchingWorkload.namedPorts.length > 0)
          ) {
            findings.push({
              code: "K8S_SERVICE_TARGETPORT_MISMATCH",
              file: svc.file,
              layer: "Kubernetes :: Service Discovery / Port Mapping",
              issue: `Service '${svc.name}' routes to \`targetPort: ${tp}\`, but ${matchingWorkload.kind} '${matchingWorkload.name}' exposes containerPort [${matchingWorkload.containerPorts.join(", ")}].`,
              fix: `Update \`targetPort\` on Service '${svc.name}' to ${matchingWorkload.containerPorts[0] || "match containerPort"}.`
            });
          }
        }
      }
    }
  }

  return findings;
}

function extractIndentedKeyValues(doc, blockRegex) {
  const m = doc.match(blockRegex);
  if (!m) return {};
  const map = {};
  const lines = m[1].split(/\r?\n/).filter(Boolean);
  if (lines.length === 0) return map;
  const baseIndent = (lines[0].match(/^[ \t]*/) || [""])[0].length;

  for (const line of lines) {
    const indent = (line.match(/^[ \t]*/) || [""])[0].length;
    if (indent !== baseIndent) continue;
    const kv = line.trim().match(/^([A-Za-z0-9_./-]+):\s*["']?([^"'#\s]+)["']?/);
    if (kv) {
      map[kv[1]] = kv[2];
    }
  }
  return map;
}
