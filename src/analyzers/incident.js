import { discoverWorkspaceAssets } from "../exec/runner.js";
import { triageCicd } from "./cicd.js";
import { triageDocker } from "./docker.js";
import { triageKubernetes } from "./kubernetes.js";

/**
 * Cross-stack unified DevOps incident triage.
 * Automatically inspects and correlates CI/CD -> Docker -> Kubernetes failures
 * to identify the true upstream root cause vs downstream symptom cascades.
 */
export async function triageIncident({
  cwd = process.cwd(),
  symptom = "",
  logText = "",
  namespace = "default",
  collectLive = true
} = {}) {
  const combinedInput = `${symptom}\n${logText}`.trim();
  const assets = discoverWorkspaceAssets(cwd);

  const mentionsCicd =
    /\b(github actions|gitlab|jenkins|workflow|pipeline|gh run|npm ci|terraform|oidc|deploy job)\b/i.test(
      combinedInput
    ) || assets.cicd.length > 0;
  const mentionsDocker =
    /\b(docker|dockerfile|compose|container|buildx|image|entrypoint|137|127|126|exec format error)\b/i.test(
      combinedInput
    ) || assets.docker.length > 0;
  const mentionsK8s =
    /\b(k8s|kubernetes|kubectl|pod|deployment|crashloop|oomkilled|imagepull|pending|namespace|helm|service|ingress|endpoints)\b/i.test(
      combinedInput
    ) || assets.kubernetes.length > 0;

  // Run all relevant domain analyzers in parallel (defaulting to all three if nothing matched)
  const runAll = !mentionsCicd && !mentionsDocker && !mentionsK8s;
  const tasks = [];

  if (runAll || mentionsCicd) {
    tasks.push(triageCicd({ cwd, logText: combinedInput, collectLive }));
  }
  if (runAll || mentionsDocker) {
    tasks.push(triageDocker({ cwd, logText: combinedInput, collectLive }));
  }
  if (runAll || mentionsK8s) {
    tasks.push(triageKubernetes({ cwd, namespace, logText: combinedInput, collectLive }));
  }

  const reports = await Promise.all(tasks);

  const isGenericFallback = (r) =>
    [
      "CICD_UNCLASSIFIED_STEP_ERROR",
      "DOCKER_BUILD_OR_RUNTIME_ERROR",
      "K8S_UNCLASSIFIED_ERROR"
    ].includes(r.what.failureId) &&
    (r.what.staticConfigIssues?.length || 0) === 0 &&
    (r.what.brokenContainers?.length || 0) === 0 &&
    (r.what.brokenPods?.length || 0) === 0;

  const hasConcreteMatchSomewhere = reports.some((r) => !r.healthy && !isGenericFallback(r));

  // Filter out false-positive generic error echoes in sibling domains when a concrete domain signature matched
  const failingReports = reports.filter(
    (r) => !r.healthy && !(hasConcreteMatchSomewhere && isGenericFallback(r))
  );

  // Deterministic, transitive root-cause origin score:
  // Concrete artifact/workload signature (100) > downstream CI rollout timeout wrapper (50) > generic error (10)
  const severityScore = { critical: 4, high: 3, medium: 2, info: 0 };
  const originScore = (r) => {
    if (r.healthy) return 0;
    const base = isGenericFallback(r)
      ? 10
      : r.what.failureId === "CICD_KUBE_ROLLOUT_FAILED"
        ? 50
        : 100;
    // Domain affinity tie-breaker: artifact/runtime layers precede delivery pipeline symptom layers
    const layerOrder = r.domain === "docker" ? 0.3 : r.domain === "kubernetes" ? 0.2 : 0.1;
    return base + (severityScore[r.what.severity] || 0) + layerOrder;
  };

  const ranked = [...(failingReports.length > 0 ? failingReports : reports)].sort(
    (a, b) => originScore(b) - originScore(a)
  );

  const primaryReport = ranked[0];
  const causalChain = buildCausalChain(failingReports, primaryReport);

  return {
    incidentSummary: {
      healthy: failingReports.length === 0,
      domainsInspected: reports.map((r) => r.domain),
      domainsBroken: failingReports.map((r) => r.domain),
      primaryOriginDomain: primaryReport.domain,
      whereTriageIsHappening: primaryReport.where,
      whatFailed: {
        failureId: primaryReport.what.failureId,
        severity: primaryReport.what.severity,
        title: primaryReport.what.title,
        evidence: primaryReport.what.evidence
      },
      causalChain,
      rootCause: primaryReport.rootCause,
      immediateFixSteps: primaryReport.remediation.immediateSteps,
      howToAutomate: primaryReport.automation
    },
    domainBreakdown: reports
  };
}

function buildCausalChain(failingReports, primary) {
  if (failingReports.length === 0) {
    return ["No active failures detected across inspected DevOps layers."];
  }
  if (failingReports.length === 1) {
    return [
      `[${primary.domain.toUpperCase()}] ${primary.where.layer} -> ${primary.what.title}`
    ];
  }

  const byDomain = new Map(failingReports.map((r) => [r.domain, r]));
  const chain = [];
  if (byDomain.has("docker")) {
    const d = byDomain.get("docker");
    chain.push(`1. Container/Artifact Layer (${d.where.layer}): ${d.what.title}`);
  }
  if (byDomain.has("kubernetes")) {
    const k = byDomain.get("kubernetes");
    chain.push(`${chain.length + 1}. Cluster Workload Layer (${k.where.layer}): ${k.what.title}`);
  }
  if (byDomain.has("cicd")) {
    const c = byDomain.get("cicd");
    chain.push(`${chain.length + 1}. Pipeline Delivery Layer (${c.where.layer}): ${c.what.title}`);
  }
  return chain;
}
