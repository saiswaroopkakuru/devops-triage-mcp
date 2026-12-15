import fs from "node:fs";
import path from "node:path";
import { discoverWorkspaceAssets, executeDevOpsCommand } from "../exec/runner.js";
import { extractGenericErrorLines, matchFailureSignatures } from "../signatures/knowledge-base.js";
import { generateAutomationBlueprint } from "./automation.js";

/**
 * Triage broken CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, or raw pipeline logs).
 */
export async function triageCicd({
  cwd = process.cwd(),
  logText = "",
  workflowPath = "",
  runId = "",
  collectLive = true
} = {}) {
  const targetDir = path.resolve(cwd);
  const collectedCommands = [];
  const rawChunks = [];

  if (logText) {
    rawChunks.push(logText);
  }

  // 1. Live collection via GitHub CLI (`gh`) if enabled and available
  if (collectLive) {
    if (runId) {
      const viewRes = await executeDevOpsCommand(
        "gh",
        ["run", "view", String(runId), "--log-failed"],
        { cwd: targetDir, timeoutMs: 15000 }
      );
      collectedCommands.push({
        command: viewRes.command,
        ok: viewRes.ok,
        exitCode: viewRes.exitCode
      });
      if (viewRes.stdout || viewRes.stderr) {
        rawChunks.push(`${viewRes.stdout}\n${viewRes.stderr}`);
      }
    } else if (!logText) {
      const listRes = await executeDevOpsCommand(
        "gh",
        ["run", "list", "--limit", "5", "--json", "databaseId,name,workflowName,conclusion,status,headBranch,event"],
        { cwd: targetDir, timeoutMs: 10000 }
      );
      collectedCommands.push({
        command: listRes.command,
        ok: listRes.ok,
        exitCode: listRes.exitCode
      });

      if (listRes.ok && listRes.stdout) {
        try {
          const runs = JSON.parse(listRes.stdout);
          const failedRun = runs.find((r) => r.conclusion === "failure" || r.conclusion === "timed_out");
          if (failedRun) {
            const failedLogs = await executeDevOpsCommand(
              "gh",
              ["run", "view", String(failedRun.databaseId), "--log-failed"],
              { cwd: targetDir, timeoutMs: 15000 }
            );
            collectedCommands.push({
              command: failedLogs.command,
              ok: failedLogs.ok,
              exitCode: failedLogs.exitCode
            });
            rawChunks.push(
              `GitHub Actions Failed Run #${failedRun.databaseId} (${failedRun.workflowName} / ${failedRun.name} on ${failedRun.headBranch}):\n${failedLogs.stdout}\n${failedLogs.stderr}`
            );
          }
        } catch {
          rawChunks.push(listRes.stdout);
        }
      }
    }
  }

  // 2. Inspect workflow files in workspace or explicitly specified workflowPath
  const assets = discoverWorkspaceAssets(targetDir);
  const candidateFiles = workflowPath
    ? [path.isAbsolute(workflowPath) ? workflowPath : path.join(targetDir, workflowPath)]
    : assets.cicd.map((rel) => path.join(targetDir, rel));

  const staticFindings = [];
  for (const filePath of candidateFiles.slice(0, 8)) {
    if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
      const content = fs.readFileSync(filePath, "utf8");
      const relPath = path.relative(targetDir, filePath) || path.basename(filePath);
      staticFindings.push(...auditWorkflowConfig(relPath, content));
    }
  }

  const combinedText = rawChunks.join("\n\n");
  const location = extractPipelineLocation(combinedText, candidateFiles, targetDir);
  const signatureMatches = [
    ...matchFailureSignatures(combinedText, { domain: "cicd" }),
    ...matchFailureSignatures(combinedText, { domain: "docker" }),
    ...matchFailureSignatures(combinedText, { domain: "kubernetes" })
  ];
  const uniqueMatches = deduplicateById(signatureMatches);
  const genericErrors = extractGenericErrorLines(combinedText);

  const primary = uniqueMatches[0] || null;
  const recommendedTemplate = primary?.automation?.template || "preflight-gate";
  const automationBlueprint = generateAutomationBlueprint({
    template: recommendedTemplate,
    failureId: primary?.id || "CICD_PIPELINE_FAILURE"
  });

  return {
    domain: "cicd",
    healthy: !primary && genericErrors.length === 0 && staticFindings.length === 0,
    where: {
      provider: location.provider,
      workflowFile: location.workflowFile || (assets.cicd[0] ?? null),
      job: location.job,
      step: location.step,
      failingCommand: location.failingCommand,
      layer: primary?.layer || staticFindings[0]?.layer || "CI/CD :: Pipeline Execution"
    },
    what: {
      failureId: primary?.id || (genericErrors.length > 0 ? "CICD_UNCLASSIFIED_STEP_ERROR" : "NO_ACTIVE_FAILURE_DETECTED"),
      severity: primary?.severity || (genericErrors.length > 0 ? "high" : staticFindings.length > 0 ? "medium" : "info"),
      title:
        primary?.title ||
        (genericErrors.length > 0
          ? `Pipeline step failed (${genericErrors[0].text.slice(0, 120)})`
          : staticFindings.length > 0
            ? `Detected ${staticFindings.length} CI/CD workflow risk(s) in configuration`
            : "No broken CI/CD run or error signature detected"),
      exitCode: location.exitCode,
      evidence: primary?.evidence || genericErrors.slice(0, 5).map((e) => `L${e.lineNumber}: ${e.text}`),
      secondaryFailures: uniqueMatches.slice(1, 4).map((m) => ({
        id: m.id,
        layer: m.layer,
        title: m.title
      })),
      staticConfigIssues: staticFindings
    },
    rootCause: {
      explanation:
        primary?.rootCause ||
        (genericErrors.length > 0
          ? "A pipeline command exited non-zero. Inspect the earliest error line above the exit code marker, as subsequent step errors are usually downstream cascades."
          : staticFindings.length > 0
            ? staticFindings.map((f) => `${f.file}: ${f.issue}`).join(" | ")
            : "No failure log or failing GitHub Actions run was found."),
      confidence: primary?.confidence || (genericErrors.length > 0 ? "medium" : "low"),
      verifyCommands: primary?.verifyCommands || ["gh run list --limit 5", "gh run view --log-failed", "git status"]
    },
    remediation: {
      immediateSteps:
        primary?.fixSteps ||
        (staticFindings.length > 0
          ? staticFindings.map((f) => f.fix)
          : ["Pass the failing CI log text (`logText`), workflow file (`workflowPath`), or GitHub Actions `runId` to pinpoint the failing step."])
    },
    automation: {
      strategy:
        primary?.automation?.strategy ||
        "Add a fail-fast DevOps preflight stage and concurrency serialization to catch config/secret/lockfile errors before build & deploy stages.",
      blueprint: automationBlueprint
    },
    diagnosticsExecuted: collectedCommands
  };
}

function extractPipelineLocation(logText, candidateFiles, targetDir) {
  let provider = "Generic CI/CD";
  if (/##\[group\]|##\[error\]|Runner\.Worker|actions\//i.test(logText) || candidateFiles.some((f) => f.includes(".github"))) {
    provider = "GitHub Actions";
  } else if (/gitlab-runner|Running with gitlab-runner/i.test(logText) || candidateFiles.some((f) => f.endsWith(".gitlab-ci.yml"))) {
    provider = "GitLab CI";
  } else if (/Jenkins|\[Pipeline\]/i.test(logText) || candidateFiles.some((f) => /jenkinsfile$/i.test(f))) {
    provider = "Jenkins";
  }

  // GitHub Actions `gh run view --log-failed` formats lines as: `<job>\t<step>\t<timestamp> <line>`
  let job = null;
  let step = null;
  const ghTabMatch = logText.match(/^([^\t\r\n]+)\t([^\t\r\n]+)\t\d{4}-\d{2}-\d{2}T/m);
  if (ghTabMatch) {
    job = ghTabMatch[1].trim();
    step = ghTabMatch[2].trim();
  }

  if (!job) {
    const jobMatch = logText.match(/\b(?:Job|Stage)\s+['"]?([A-Za-z0-9_./ -]+)['"]?\s+(?:failed|error)/i);
    if (jobMatch) job = jobMatch[1].trim();
  }
  if (!step) {
    const stepMatch =
      logText.match(/##\[group\]Run\s+([^\r\n]+)/) ||
      logText.match(/Step\s+['"]?([^'"\r\n]+)['"]?\s+failed/i) ||
      logText.match(/\[Pipeline\]\s*\{\s*\(([^)]+)\)/);
    if (stepMatch) step = stepMatch[1].trim();
  }

  const cmdMatch =
    logText.match(/\$\s+([^\r\n]+)/) ||
    logText.match(/Run\s+((?:npm|pnpm|yarn|docker|kubectl|helm|terraform|pytest|go|cargo|mvn|gradle)\s+[^\r\n]+)/);
  const exitMatch = logText.match(/exit code (\d+)/i);

  const relFiles = candidateFiles
    .filter((f) => fs.existsSync(f))
    .map((f) => path.relative(targetDir, f) || path.basename(f));

  return {
    provider,
    workflowFile: relFiles[0] || null,
    job,
    step,
    failingCommand: cmdMatch ? cmdMatch[1].trim().slice(0, 180) : null,
    exitCode: exitMatch ? Number.parseInt(exitMatch[1], 10) : null
  };
}

function auditWorkflowConfig(file, content) {
  const findings = [];
  const usesCloudOidc =
    /aws-actions\/configure-aws-credentials|google-github-actions\/auth|azure\/login/i.test(content);
  const hasIdTokenWrite = /id-token:\s*write/i.test(content);

  if (usesCloudOidc && !hasIdTokenWrite) {
    findings.push({
      file,
      layer: "CI/CD :: Cloud IAM / OIDC Federation",
      issue: "Workflow uses cloud OIDC auth action without `permissions: id-token: write`.",
      fix: "Add `permissions: { id-token: write, contents: read }` to the workflow or job."
    });
  }

  if (/ghcr\.io/i.test(content) && /docker\/build-push-action|docker push/i.test(content) && !/packages:\s*write/i.test(content)) {
    findings.push({
      file,
      layer: "CI/CD :: Container Registry Auth",
      issue: "Workflow pushes to ghcr.io without `permissions: packages: write`.",
      fix: "Add `packages: write` under job `permissions`."
    });
  }

  if (/terraform\s+apply|kubectl\s+apply|helm\s+upgrade/i.test(content) && !/\bconcurrency:/i.test(content)) {
    findings.push({
      file,
      layer: "CI/CD :: Deployment Serialization",
      issue: "Workflow runs `kubectl apply` / `helm upgrade` / `terraform apply` without a `concurrency:` lock group.",
      fix: "Add `concurrency: { group: deploy-${{ github.ref }}, cancel-in-progress: false }` to prevent racing deploys and state lock collisions."
    });
  }

  return findings;
}

function deduplicateById(items) {
  const seen = new Set();
  return items.filter((item) => {
    if (seen.has(item.id)) return false;
    seen.add(item.id);
    return true;
  });
}
