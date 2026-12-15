import fs from "node:fs";
import path from "node:path";
import { discoverWorkspaceAssets, executeDevOpsCommand } from "../exec/runner.js";
import { extractGenericErrorLines, matchFailureSignatures } from "../signatures/knowledge-base.js";
import { generateAutomationBlueprint } from "./automation.js";

/**
 * Triage broken Docker builds, crashed/unhealthy containers, daemon connectivity, and Compose stacks.
 */
export async function triageDocker({
  cwd = process.cwd(),
  container = "",
  logText = "",
  dockerfilePath = "",
  composePath = "",
  collectLive = true
} = {}) {
  const targetDir = path.resolve(cwd);
  const diagnosticsExecuted = [];
  const rawChunks = [];
  const brokenContainers = [];

  if (logText) {
    rawChunks.push(logText);
  }

  // 1. Live Docker engine & container inspection
  if (collectLive) {
    const infoRes = await executeDevOpsCommand(
      "docker",
      ["version", "--format", "Client={{.Client.Version}} Server={{.Server.Version}}"],
      { cwd: targetDir, timeoutMs: 8000 }
    );
    diagnosticsExecuted.push({
      command: infoRes.command,
      ok: infoRes.ok,
      exitCode: infoRes.exitCode
    });

    if (!infoRes.ok && !infoRes.missingBinary) {
      rawChunks.push(`Docker Engine Error:\n${infoRes.stderr}\n${infoRes.stdout}`);
    } else if (infoRes.ok) {
      if (container) {
        await collectContainerDetails(container, targetDir, diagnosticsExecuted, rawChunks, brokenContainers);
      } else {
        const psRes = await executeDevOpsCommand(
          "docker",
          ["ps", "-a", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}"],
          { cwd: targetDir, timeoutMs: 8000 }
        );
        diagnosticsExecuted.push({
          command: psRes.command,
          ok: psRes.ok,
          exitCode: psRes.exitCode
        });

        if (psRes.ok && psRes.stdout) {
          const lines = psRes.stdout.split(/\r?\n/).filter(Boolean);
          for (const line of lines) {
            const [id, name, image, status = ""] = line.split("\t");
            const isBroken =
              /Exited \(([1-9]\d*)\)|Restarting|unhealthy|Dead/i.test(status);
            if (isBroken) {
              await collectContainerDetails(
                name || id,
                targetDir,
                diagnosticsExecuted,
                rawChunks,
                brokenContainers,
                { id, name, image, status }
              );
            }
            if (brokenContainers.length >= 4) break;
          }
        }
      }
    }
  }

  // 2. Static audit of Dockerfile & docker-compose.yml in workspace
  const assets = discoverWorkspaceAssets(targetDir);
  const staticFindings = [];

  const dockerfiles = dockerfilePath
    ? [path.isAbsolute(dockerfilePath) ? dockerfilePath : path.join(targetDir, dockerfilePath)]
    : assets.docker
        .filter((f) => /dockerfile/i.test(f))
        .map((f) => path.join(targetDir, f));

  for (const df of dockerfiles.slice(0, 4)) {
    if (fs.existsSync(df) && fs.statSync(df).isFile()) {
      const rel = path.relative(targetDir, df) || path.basename(df);
      staticFindings.push(...auditDockerfile(rel, fs.readFileSync(df, "utf8"), targetDir));
    }
  }

  const composeFiles = composePath
    ? [path.isAbsolute(composePath) ? composePath : path.join(targetDir, composePath)]
    : assets.docker
        .filter((f) => /compose/i.test(f))
        .map((f) => path.join(targetDir, f));

  for (const cf of composeFiles.slice(0, 3)) {
    if (fs.existsSync(cf) && fs.statSync(cf).isFile()) {
      const rel = path.relative(targetDir, cf) || path.basename(cf);
      staticFindings.push(...auditComposeFile(rel, fs.readFileSync(cf, "utf8")));
    }
  }

  const combinedText = rawChunks.join("\n\n");
  const matches = matchFailureSignatures(combinedText, { domain: "docker" });
  const genericErrors = extractGenericErrorLines(combinedText);
  const primary = matches[0] || null;

  const targetContainer = brokenContainers[0] || (container ? { name: container } : null);
  const automationBlueprint = generateAutomationBlueprint({
    template: primary?.automation?.template || "docker-hardening",
    serviceName: targetContainer?.name || "app",
    failureId: primary?.id || "DOCKER_FAILURE"
  });

  return {
    domain: "docker",
    healthy: !primary && brokenContainers.length === 0 && genericErrors.length === 0 && staticFindings.length === 0,
    where: {
      container: targetContainer?.name || null,
      image: targetContainer?.image || null,
      dockerfile: dockerfiles[0] ? path.relative(targetDir, dockerfiles[0]) || path.basename(dockerfiles[0]) : null,
      composeFile: composeFiles[0] ? path.relative(targetDir, composeFiles[0]) || path.basename(composeFiles[0]) : null,
      layer:
        primary?.layer ||
        staticFindings[0]?.layer ||
        (brokenContainers.length > 0 ? "Docker :: Container Runtime Process" : "Docker :: Build & Engine")
    },
    what: {
      failureId:
        primary?.id ||
        (brokenContainers.length > 0
          ? `DOCKER_CONTAINER_EXIT_${brokenContainers[0].exitCode ?? "NONZERO"}`
          : genericErrors.length > 0
            ? "DOCKER_BUILD_OR_RUNTIME_ERROR"
            : "NO_ACTIVE_FAILURE_DETECTED"),
      severity:
        primary?.severity ||
        (brokenContainers.length > 0 || genericErrors.length > 0
          ? "high"
          : staticFindings.length > 0
            ? "medium"
            : "info"),
      title:
        primary?.title ||
        (brokenContainers.length > 0
          ? `Container '${brokenContainers[0].name}' unhealthy/crashed (${brokenContainers[0].status})`
          : genericErrors.length > 0
            ? `Docker error: ${genericErrors[0].text.slice(0, 120)}`
            : staticFindings.length > 0
              ? `Detected ${staticFindings.length} Dockerfile/Compose configuration risk(s)`
              : "No broken Docker containers or build failures detected"),
      brokenContainers,
      evidence: primary?.evidence || genericErrors.slice(0, 5).map((e) => `L${e.lineNumber}: ${e.text}`),
      secondaryFailures: matches.slice(1, 4).map((m) => ({
        id: m.id,
        layer: m.layer,
        title: m.title
      })),
      staticConfigIssues: staticFindings
    },
    rootCause: {
      explanation:
        primary?.rootCause ||
        (brokenContainers.length > 0
          ? `Container '${brokenContainers[0].name}' exited with code ${brokenContainers[0].exitCode} (OOMKilled=${brokenContainers[0].oomKilled}). Inspect captured container stderr lines for the fatal exception.`
          : staticFindings.length > 0
            ? staticFindings.map((f) => `${f.file}: ${f.issue}`).join(" | ")
            : "No failing Docker daemon, container, or error log was detected."),
      confidence: primary?.confidence || (brokenContainers.length > 0 ? "high" : "low"),
      verifyCommands: primary?.verifyCommands || [
        "docker ps -a",
        container ? `docker logs --tail 100 ${container}` : "docker compose ps",
        container ? `docker inspect ${container}` : "docker info"
      ]
    },
    remediation: {
      immediateSteps:
        primary?.fixSteps ||
        (staticFindings.length > 0
          ? staticFindings.map((f) => f.fix)
          : ["Provide `container` name, `logText` from `docker build`/`docker logs`, or point `cwd` to the repository with the Dockerfile/Compose stack."])
    },
    automation: {
      strategy:
        primary?.automation?.strategy ||
        "Harden images with LF line-ending enforcement, `init: true` signal forwarding, container healthchecks, and `service_healthy` Compose startup ordering.",
      blueprint: automationBlueprint
    },
    diagnosticsExecuted
  };
}

async function collectContainerDetails(
  nameOrId,
  cwd,
  diagnosticsExecuted,
  rawChunks,
  brokenContainers,
  summary = {}
) {
  const inspectRes = await executeDevOpsCommand(
    "docker",
    [
      "inspect",
      nameOrId,
      "--format",
      "Name={{.Name}} Image={{.Config.Image}} Status={{.State.Status}} ExitCode={{.State.ExitCode}} OOMKilled={{.State.OOMKilled}} Error={{.State.Error}} RestartCount={{.RestartCount}}"
    ],
    { cwd, timeoutMs: 8000 }
  );
  diagnosticsExecuted.push({
    command: inspectRes.command,
    ok: inspectRes.ok,
    exitCode: inspectRes.exitCode
  });

  const logsRes = await executeDevOpsCommand(
    "docker",
    ["logs", "--tail", "100", nameOrId],
    { cwd, timeoutMs: 8000 }
  );
  diagnosticsExecuted.push({
    command: logsRes.command,
    ok: logsRes.ok,
    exitCode: logsRes.exitCode
  });

  const inspectLine = inspectRes.stdout.trim();
  const exitMatch = inspectLine.match(/ExitCode=(-?\d+)/);
  const oomMatch = inspectLine.match(/OOMKilled=(true|false)/i);
  const exitCode = exitMatch ? Number.parseInt(exitMatch[1], 10) : null;
  const oomKilled = oomMatch ? oomMatch[1].toLowerCase() === "true" : false;

  brokenContainers.push({
    name: summary.name || nameOrId,
    image: summary.image || null,
    status: summary.status || inspectLine,
    exitCode,
    oomKilled
  });

  rawChunks.push(
    `Container ${nameOrId} Inspect:\n${inspectLine}\n${oomKilled ? '"OOMKilled": true\nexit code 137' : exitCode !== null ? `exit code ${exitCode}` : ""}\nLogs:\n${logsRes.stdout}\n${logsRes.stderr}`
  );
}

function auditDockerfile(file, content, rootDir) {
  const findings = [];

  if (!/\bHEALTHCHECK\b/i.test(content)) {
    findings.push({
      file,
      layer: "Docker :: Container Health Lifecycle",
      issue: "Dockerfile has no `HEALTHCHECK` instruction; broken containers may appear `Up` while deadlocked.",
      fix: "Add a `HEALTHCHECK` command or configure `healthcheck:` in `docker-compose.yml`."
    });
  }

  // Check if an entrypoint .sh script in workspace has CRLF line endings
  const entrypointMatch = content.match(/(?:ENTRYPOINT|CMD)\s*\[\s*"([^"]+\.sh)"/i);
  if (entrypointMatch) {
    const scriptRel = entrypointMatch[1].replace(/^\.?\//, "");
    const candidate = path.join(rootDir, path.basename(scriptRel));
    if (fs.existsSync(candidate)) {
      const raw = fs.readFileSync(candidate, "utf8");
      if (raw.includes("\r\n") && !/dos2unix|sed\s+-i\s+'s\/\\r\$\/\/'/i.test(content)) {
        findings.push({
          file: path.basename(candidate),
          layer: "Docker :: Image Entrypoint / Windows CRLF Shebang",
          issue: `Entrypoint script '${path.basename(candidate)}' contains Windows CRLF (\\r\\n) line endings, which triggers Linux container exit code 127.`,
          fix: "Convert script to LF line endings and add `*.sh text eol=lf` to `.gitattributes`."
        });
      }
    }
    if (!/chmod\s+\+x/i.test(content)) {
      findings.push({
        file,
        layer: "Docker :: Filesystem Permissions",
        issue: `Dockerfile references shell entrypoint '${entrypointMatch[1]}' without \`RUN chmod +x\`, risking exit code 126.`,
        fix: `Add \`RUN chmod +x ${entrypointMatch[1]}\` before switching to a non-root USER.`
      });
    }
  }

  if (/^FROM\s+\S+:latest\b/im.test(content)) {
    findings.push({
      file,
      layer: "Docker :: Base Image Reproducibility",
      issue: "Dockerfile uses mutable `:latest` base image tag, risking sudden upstream breaking changes.",
      fix: "Pin base image to a specific version + OS variant (e.g. `node:22-bookworm-slim`)."
    });
  }

  return findings;
}

function auditComposeFile(file, content) {
  const findings = [];
  if (/(localhost|127\.0\.0\.1):(5432|3306|6379|27017)/i.test(content)) {
    findings.push({
      file,
      layer: "Docker :: Bridge Network / Inter-Container Service Discovery",
      issue:
        "Compose environment variable points to `localhost`/`127.0.0.1` for a database/cache port; inside a container `localhost` is its own isolated namespace.",
      fix: "Replace `localhost` with the Compose service hostname (e.g., `db:5432` or `redis:6379`)."
    });
  }
  if (/\bdepends_on:\s*\r?\n\s+-\s+\w+/m.test(content)) {
    findings.push({
      file,
      layer: "Docker :: Compose Startup Ordering",
      issue: "List-style `depends_on` only waits for container start, not DB/service readiness, causing startup connection race crashes.",
      fix: "Use `depends_on: { db: { condition: service_healthy } }` paired with a service `healthcheck`."
    });
  }
  return findings;
}
