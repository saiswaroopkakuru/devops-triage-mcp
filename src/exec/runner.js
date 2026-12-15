import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { CATEGORIES, TOOL_CATALOG, getTool, installHint } from "../catalog/tools.js";

export const ALLOWED_BINARIES = new Set(TOOL_CATALOG.map((tool) => tool.binary));

// Permanently blocked catastrophic argument patterns, even when allowWrite=true.
const PERMANENTLY_BLOCKED_PATTERNS = [
  /\bdelete\s+(namespace|ns)\s+(kube-system|default|kube-public)\b/i,
  /\bdelete\b.*--all\b/i,
  /\bsystem\s+prune\b.*(-a|--all|--volumes)/i,
  /\bdestroy\b.*-auto-approve/i,
  /\bpush\b.*(--force|-f)\b/i,
  /\breset\b.*--hard\b/i,
  /\bclean\b.*-fd/i
];

// Commands whose output is a credential. Never returned through MCP, even with allowWrite=true.
const SECRET_EXPOSURE_PATTERNS = [
  /^kubectl\b.*\bconfig\s+view\b.*--raw\b/i,
  /^(gh|glab)\b.*\bauth\s+token\b/i,
  /^(gh|glab)\b.*\bauth\s+status\b.*(--show-token|\s-t\b)/i,
  /^aws\b.*\b(ecr\s+get-login-password|sts\s+get-session-token|configure\s+(get|export-credentials))\b/i,
  /^az\b.*\baccount\s+get-access-token\b/i,
  /^gcloud\b.*\bauth\b.*\bprint-(access|identity)-token\b/i,
  /^vault\b.*\b(read|kv\s+get|token\s+create|print\s+token)\b/i
];

// Characters that are safe inside a double-quoted argument passed through cmd.exe to a .cmd/.bat shim.
const SAFE_CMD_SHIM_ARG = /^[\w\-.,:/\\=@+~*?#{}[\] ]*$/;

const COMPOSE_FLAGS_WITH_VALUE = new Set([
  "-f", "--file", "-p", "--project-name", "--env-file", "--profile", "--project-directory", "--ansi", "--progress"
]);

function normalizeBinary(binary) {
  return path.basename(String(binary)).replace(/\.(exe|cmd|bat)$/i, "").toLowerCase();
}

/**
 * Strip leading global flags so we can accurately check the actual subcommand
 * (e.g., `kubectl -n payments describe pod api-0` -> `["describe", "pod", "api-0"]`).
 */
export function extractSubcommandTokens(binary, args) {
  const flagsWithVal = new Set(getTool(binary)?.globalFlags || []);
  const tokens = [];
  let i = 0;
  while (i < args.length) {
    const arg = args[i];
    // `docker compose -f x.yml -p app ps` -> ["compose", "ps"]
    if (tokens.length === 1 && tokens[0] === "compose" && arg.startsWith("-")) {
      i += COMPOSE_FLAGS_WITH_VALUE.has(arg) ? 2 : 1;
      continue;
    }
    if (tokens.length === 0 && arg.startsWith("-")) {
      if (binary === "terraform" && arg.startsWith("-chdir=")) {
        i += 1;
        continue;
      }
      if (arg === "--version" || arg === "-v") {
        tokens.push(arg);
        i += 1;
        continue;
      }
      if (arg.includes("=")) {
        i += 1;
        continue;
      }
      if (flagsWithVal.has(arg)) {
        i += 2;
        continue;
      }
      i += 1;
      continue;
    }
    tokens.push(arg);
    i += 1;
  }
  return tokens;
}

function streamingViolation(binary, subTokens, args) {
  const longFollow = args.find((a) => /^--(follow|watch|watch-only)(=(true|1))?$/i.test(a));
  const logsAt = args.indexOf("logs");
  const shortFollow = subTokens.includes("logs") && logsAt !== -1 && args.slice(logsAt + 1).includes("-f");
  const kubectlWatch = binary === "kubectl" && args.includes("-w");
  if (longFollow || shortFollow || kubectlWatch) {
    return "Streaming flags (-f/--follow/-w/--watch) hang non-interactive MCP calls. Omit follow/watch and use --tail or --since instead.";
  }
  return null;
}

export function checkCommandPolicy(binary, args = [], { allowWrite = false } = {}) {
  const normalizedBin = normalizeBinary(binary);
  const tool = getTool(normalizedBin);
  if (!tool) {
    return {
      allowed: false,
      reason: `Binary '${binary}' is not in the DevOps allowlist. Read resource devops://catalog/tools for the ${ALLOWED_BINARIES.size} supported CLIs.`
    };
  }

  for (const arg of args) {
    if (typeof arg !== "string") {
      return { allowed: false, reason: "All command arguments must be strings." };
    }
    if (arg.includes("\0") || arg.includes("\n") || arg.includes("\r")) {
      return { allowed: false, reason: "Control characters/newlines are forbidden in arguments." };
    }
  }

  const joined = `${normalizedBin} ${args.join(" ")}`;
  for (const pattern of PERMANENTLY_BLOCKED_PATTERNS) {
    if (pattern.test(joined)) {
      return {
        allowed: false,
        reason: `Command blocked by permanent safety guardrail (${pattern}). Run destructive cluster/system deletions manually.`
      };
    }
  }
  for (const pattern of SECRET_EXPOSURE_PATTERNS) {
    if (pattern.test(joined)) {
      return {
        allowed: false,
        reason: "Command prints credentials or secret values, which are never returned through MCP. Run it in your own terminal."
      };
    }
  }

  // The catalog's version probe is always safe.
  if (tool.version && args.length === tool.version.length && tool.version.every((v, i) => v === args[i])) {
    return { allowed: true, binary: normalizedBin, isMutating: false };
  }

  const subTokens = extractSubcommandTokens(normalizedBin, args);
  const streaming = streamingViolation(normalizedBin, subTokens, args);
  if (streaming) {
    return { allowed: false, reason: streaming };
  }
  const matches = (tokens) =>
    (tool.readOnly || []).some((prefix) =>
      prefix.every((token, idx) => (tokens[idx] || "").toLowerCase() === token.toLowerCase())
    );
  // Raw args cover flag-style read-only commands (`act --list`, `dotnet --info`).
  const prefixMatch = matches(subTokens) || matches(args);
  if (subTokens.length === 0 && !prefixMatch) {
    return { allowed: false, reason: `Missing subcommand for '${normalizedBin}'.` };
  }

  const blockedArg = (tool.blockedArgs || []).find((b) => args.some((a) => a === b || a.startsWith(`${b}=`)));
  let isReadOnly = !blockedArg && (tool.anyArgs || prefixMatch);

  // `git branch` with -d/-D/-m is mutating
  if (
    normalizedBin === "git" &&
    subTokens[0] === "branch" &&
    subTokens.some((t) => ["-d", "-D", "-m", "-M", "--delete"].includes(t))
  ) {
    isReadOnly = false;
  }

  if (isReadOnly) {
    return { allowed: true, binary: normalizedBin, isMutating: false };
  }

  const what = blockedArg
    ? `'${normalizedBin} ... ${blockedArg}' writes files or changes state`
    : `'${normalizedBin} ${subTokens.slice(0, 2).join(" ")}' modifies state or is not a known read-only command`;

  if (!tool.remediation) {
    return {
      allowed: false,
      isMutating: true,
      reason: `${what}. ${tool.name} is check/read-only in this server (even with allowWrite); run it in your own terminal.`
    };
  }
  if (!allowWrite) {
    return {
      allowed: false,
      isMutating: true,
      reason: `${what} and is blocked in read-only diagnostic mode. Pass allowWrite=true only when executing an approved fix.`
    };
  }
  return { allowed: true, binary: normalizedBin, isMutating: true };
}

/**
 * Tokenize a CLI command string safely into [binary, ...args] while rejecting shell chaining.
 */
export function parseCommandString(commandLine) {
  if (typeof commandLine !== "string" || !commandLine.trim()) {
    throw new Error("Command string cannot be empty.");
  }

  // Reject unquoted shell operators (`;`, `|`, `&&`, `||`, `>`, `<`, `` ` ``, `$(`)
  const tokens = [];
  let current = "";
  let quote = null;
  for (let i = 0; i < commandLine.length; i++) {
    const ch = commandLine[i];
    const next = commandLine[i + 1];

    if (quote) {
      if (ch === "\\" && (next === quote || next === "\\")) {
        current += next;
        i++;
      } else if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }

    if (
      ch === ";" ||
      ch === "|" ||
      ch === "`" ||
      ch === ">" ||
      ch === "<" ||
      (ch === "&" && next === "&") ||
      (ch === "$" && next === "(")
    ) {
      throw new Error(
        `Shell operator near '${ch}${next || ""}' is not permitted. Execute single DevOps CLI commands directly without shell chaining or pipes.`
      );
    }

    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }

    current += ch;
  }

  if (quote) {
    throw new Error(`Unclosed quote (${quote}) in command string.`);
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  if (tokens.length === 0) {
    throw new Error("No command tokens parsed.");
  }

  return {
    binary: tokens[0],
    args: tokens.slice(1)
  };
}

/**
 * Index executables on PATH: lowercase name -> candidate paths in PATH (and PATHEXT) order.
 * Only absolute PATH entries are used, so a binary planted in the analyzed repo (cwd) is never run.
 */
export function buildPathIndex(env = process.env) {
  const isWin = process.platform === "win32";
  const exts = isWin
    ? (env.PATHEXT || ".COM;.EXE;.BAT;.CMD")
        .split(";")
        .map((e) => e.toLowerCase())
        .filter((e) => [".com", ".exe", ".bat", ".cmd"].includes(e))
    : [""];
  const dirs = (env.PATH ?? env.Path ?? "")
    .split(path.delimiter)
    .map((d) => d.replace(/^"|"$/g, "").trim())
    .filter((d) => d && path.isAbsolute(d));

  const index = new Map();
  for (const dir of dirs) {
    const byName = new Map();
    for (const file of safeReadDir(dir)) {
      const lower = file.toLowerCase();
      const ext = isWin ? path.extname(lower) : "";
      const rank = exts.indexOf(ext);
      if (rank === -1) {
        continue;
      }
      const name = isWin ? lower.slice(0, -ext.length) : file;
      const prev = byName.get(name);
      if (!prev || rank < prev.rank) {
        byName.set(name, { rank, full: path.join(dir, file) });
      }
    }
    for (const [name, { full }] of byName) {
      if (!index.has(name)) {
        index.set(name, []);
      }
      index.get(name).push(full);
    }
  }
  return index;
}

export function resolveExecutable(binary, index = buildPathIndex()) {
  const key = process.platform === "win32" ? binary.toLowerCase() : binary;
  for (const candidate of index.get(key) || []) {
    try {
      if (process.platform !== "win32") {
        fs.accessSync(candidate, fs.constants.X_OK);
      }
      return candidate;
    } catch {
      // not executable; try next PATH entry
    }
  }
  return null;
}

/** Windows .cmd/.bat shims (az, gcloud, npm) cannot be spawned directly; route them through cmd.exe safely. */
export function buildInvocation(resolved, args) {
  if (process.platform === "win32" && /\.(cmd|bat)$/i.test(resolved)) {
    const unsafe = args.find((a) => !SAFE_CMD_SHIM_ARG.test(a));
    if (unsafe !== undefined) {
      return {
        error: `Argument '${unsafe}' contains characters that are unsafe to pass through cmd.exe to ${path.basename(resolved)}.`
      };
    }
    const line = [resolved, ...args].map((a) => `"${a}"`).join(" ");
    return {
      file: process.env.ComSpec || "cmd.exe",
      args: ["/d", "/s", "/c", `"${line}"`],
      options: { windowsVerbatimArguments: true }
    };
  }
  return { file: resolved, args, options: {} };
}

export function executeDevOpsCommand(
  binary,
  args = [],
  { cwd = process.cwd(), timeoutMs = 25000, allowWrite = false, maxOutputChars = 32000, pathIndex } = {}
) {
  const policy = checkCommandPolicy(binary, args, { allowWrite });
  const base = { binary, args, command: `${binary} ${args.join(" ")}`.trim(), exitCode: null, durationMs: 0, stdout: "" };
  if (!policy.allowed) {
    return Promise.resolve({ ...base, ok: false, blocked: true, stderr: policy.reason });
  }

  // Ensure docker events doesn't block indefinitely if `--until` wasn't supplied
  const finalArgs = [...args];
  const sub = extractSubcommandTokens(policy.binary, finalArgs);
  if (policy.binary === "docker" && sub[0] === "events" && !finalArgs.some((a) => a.startsWith("--until"))) {
    finalArgs.splice(finalArgs.indexOf("events") + 1, 0, "--since", "30m", "--until", "0s");
  }

  const resolvedCwd = cwd && fs.existsSync(cwd) ? cwd : process.cwd();
  const command = `${policy.binary} ${finalArgs.join(" ")}`.trim();
  const common = {
    blocked: false,
    isMutating: policy.isMutating,
    binary: policy.binary,
    args: finalArgs,
    command,
    cwd: resolvedCwd
  };

  const resolved = resolveExecutable(policy.binary, pathIndex || buildPathIndex());
  if (!resolved) {
    const tool = getTool(policy.binary);
    return Promise.resolve({
      ...common,
      ok: false,
      missingBinary: true,
      timedOut: false,
      exitCode: 127,
      durationMs: 0,
      stdout: "",
      stderr: `CLI '${policy.binary}' is not installed or not found on PATH.`,
      installHint: installHint(tool)
    });
  }

  const invocation = buildInvocation(resolved, finalArgs);
  if (invocation.error) {
    return Promise.resolve({ ...common, ok: false, blocked: true, missingBinary: false, timedOut: false, stdout: "", stderr: invocation.error, exitCode: null, durationMs: 0 });
  }

  const startedAt = Date.now();
  return new Promise((resolve) => {
    execFile(
      invocation.file,
      invocation.args,
      {
        ...invocation.options,
        cwd: resolvedCwd,
        timeout: timeoutMs,
        maxBuffer: 4 * 1024 * 1024,
        windowsHide: true,
        env: {
          ...process.env,
          NO_COLOR: "1",
          GH_PAGER: "",
          GIT_PAGER: "",
          PAGER: "",
          AWS_PAGER: "",
          GIT_TERMINAL_PROMPT: "0",
          GOTOOLCHAIN: process.env.GOTOOLCHAIN || "local"
        }
      },
      (error, stdout = "", stderr = "") => {
        const durationMs = Date.now() - startedAt;
        const missingBinary = Boolean(error && error.code === "ENOENT");
        const timedOut = Boolean(error && error.killed);
        const exitCode = error === null ? 0 : typeof error.code === "number" ? error.code : missingBinary ? 127 : 1;
        const errText = missingBinary
          ? `CLI '${policy.binary}' is not installed or not found on PATH.`
          : timedOut
            ? `Command timed out after ${timeoutMs}ms. ${stderr}`
            : stderr || (error ? error.message : "");

        resolve({
          ...common,
          ok: error === null,
          missingBinary,
          timedOut,
          resolvedPath: resolved,
          exitCode,
          durationMs,
          stdout: truncateOutput(stdout, maxOutputChars),
          stderr: truncateOutput(errText, maxOutputChars)
        });
      }
    );
  });
}

function truncateOutput(text, maxChars) {
  if (!text || text.length <= maxChars) {
    return text || "";
  }
  const half = Math.floor(maxChars / 2);
  return `${text.slice(0, half)}\n... [truncated ${text.length - maxChars} chars] ...\n${text.slice(-half)}`;
}

const ANSI = /\u001b\[[0-9;]*m/g;

function firstLine(text) {
  return (text || "").replace(ANSI, "").split(/\r?\n/).map((l) => l.trim()).find(Boolean)?.slice(0, 160) || "";
}

/** Live reachability probes, run only when the CLI is installed. */
const CONNECTIVITY_PROBES = [
  { binary: "docker", target: "Docker daemon", args: ["info", "--format", "{{.ServerVersion}}"] },
  { binary: "podman", target: "Podman machine/service", args: ["info", "--format", "{{.Host.Os}}"] },
  { binary: "kubectl", target: "Kubernetes cluster", args: ["cluster-info", "--request-timeout=5s"] },
  { binary: "gh", target: "GitHub auth", args: ["auth", "status"] }
];

/**
 * Check every DevOps CLI in the catalog: installed (PATH), version/health, live reachability,
 * install hints for what's missing, and which missing tools this workspace actually needs.
 */
export async function inspectDevOpsEnvironment(
  cwd = process.cwd(),
  { categories = [], checkConnectivity = true } = {}
) {
  const targetDir = path.resolve(cwd);
  const pathIndex = buildPathIndex();
  // Probe versions from a neutral directory so repo config can't trigger downloads or hooks.
  const probeDir = os.tmpdir();
  const selected = TOOL_CATALOG.filter((t) => categories.length === 0 || categories.includes(t.category));

  const tools = await Promise.all(
    selected.map(async (tool) => {
      const entry = { binary: tool.binary, name: tool.name, category: tool.category };
      const resolved = resolveExecutable(tool.binary, pathIndex);
      if (!resolved) {
        return { ...entry, installed: false, healthy: false, summary: "not installed", install: installHint(tool) };
      }
      if (!tool.version) {
        return { ...entry, installed: true, healthy: true, path: resolved, summary: "installed" };
      }
      const res = await executeDevOpsCommand(tool.binary, tool.version, { cwd: probeDir, timeoutMs: 15000, pathIndex });
      return {
        ...entry,
        installed: true,
        healthy: res.ok,
        path: resolved,
        summary: res.ok ? firstLine(res.stdout || res.stderr) : firstLine(res.stderr || res.stdout) || `exit ${res.exitCode}`
      };
    })
  );

  const installed = new Set(tools.filter((t) => t.installed).map((t) => t.binary));
  const connectivity = checkConnectivity
    ? await Promise.all(
        CONNECTIVITY_PROBES.filter((p) => installed.has(p.binary)).map(async (probe) => {
          const res = await executeDevOpsCommand(probe.binary, probe.args, { cwd: targetDir, timeoutMs: 10000, pathIndex });
          return {
            target: probe.target,
            command: res.command,
            reachable: res.ok,
            summary: firstLine(res.ok ? res.stdout || res.stderr : res.stderr || res.stdout)
          };
        })
      )
    : [];

  const assets = discoverWorkspaceAssets(targetDir);
  const signals = workspaceSignals(assets);
  const recommendations = selected
    .filter((tool) => !installed.has(tool.binary))
    .map((tool) => ({ tool, needs: (tool.recommendFor || []).filter((s) => signals.has(s)) }))
    .filter(({ needs }) => needs.length > 0)
    .map(({ tool, needs }) => ({
      binary: tool.binary,
      name: tool.name,
      why: needs.includes("*") ? "Needed for any repository." : `Workspace contains ${needs.join(", ")} assets.`,
      install: installHint(tool)
    }));

  const byCategory = {};
  for (const tool of tools) {
    const bucket = (byCategory[tool.category] ||= {
      label: CATEGORIES[tool.category],
      installed: [],
      missing: []
    });
    (tool.installed ? bucket.installed : bucket.missing).push(tool.binary);
  }

  return {
    cwd: targetDir,
    platform: process.platform,
    summary: {
      checked: tools.length,
      installed: installed.size,
      healthy: tools.filter((t) => t.healthy).length,
      unhealthy: tools.filter((t) => t.installed && !t.healthy).map((t) => t.binary),
      missing: tools.length - installed.size,
      recommendedToInstall: recommendations.map((r) => r.binary)
    },
    byCategory,
    recommendations,
    connectivity,
    tools,
    assets,
    workspaceSignals: [...signals].filter((s) => s !== "*")
  };
}

export function discoverWorkspaceAssets(rootDir) {
  const assets = {
    cicd: [],
    docker: [],
    kubernetes: [],
    iac: [],
    config: [],
    build: [],
    scripts: []
  };

  if (!fs.existsSync(rootDir)) {
    return assets;
  }

  const ghWorkflowsDir = path.join(rootDir, ".github", "workflows");
  for (const entry of safeReadDir(ghWorkflowsDir)) {
    if (/\.(ya?ml)$/i.test(entry)) {
      assets.cicd.push(path.join(".github", "workflows", entry));
    }
  }

  for (const name of safeReadDir(rootDir)) {
    const lower = name.toLowerCase();
    if (
      [".gitlab-ci.yml", "jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml", ".circleci", ".drone.yml", ".tekton"].includes(lower)
    ) {
      assets.cicd.push(name);
    }
    if (
      lower.startsWith("dockerfile") ||
      lower.endsWith(".dockerfile") ||
      /^docker-compose.*\.(ya?ml)$/.test(lower) ||
      /^compose.*\.(ya?ml)$/.test(lower) ||
      lower === ".dockerignore"
    ) {
      assets.docker.push(name);
    }
    if (/^(chart|helmfile|skaffold|kustomization)\.ya?ml$/.test(lower)) {
      assets.kubernetes.push(name);
    }
    if (lower.endsWith(".tf") || lower === "terragrunt.hcl" || lower.endsWith(".pkr.hcl") || /^pulumi\.ya?ml$/.test(lower)) {
      assets.iac.push(name);
    }
    if (/^(ansible\.cfg|site\.ya?ml|playbook.*\.ya?ml|prometheus.*\.ya?ml|alertmanager.*\.ya?ml)$/.test(lower)) {
      assets.config.push(name);
    }
    if (
      /^(package\.json|go\.mod|pom\.xml|build\.gradle(\.kts)?|requirements.*\.txt|pyproject\.toml|setup\.py|makefile|cargo\.toml)$/.test(lower) ||
      /\.(csproj|fsproj|sln)$/.test(lower)
    ) {
      assets.build.push(name);
    }
    if (lower.endsWith(".sh")) {
      assets.scripts.push(name);
    }
  }

  // Scan common deploy / infra subdirectories one level deep
  for (const dirName of ["k8s", "kubernetes", "manifests", "deploy", "deployments", "charts", "helm", "infra", "terraform", "iac", "scripts"]) {
    const subDir = path.join(rootDir, dirName);
    if (!fs.existsSync(subDir) || !fs.statSync(subDir).isDirectory()) {
      continue;
    }
    for (const file of safeReadDir(subDir).slice(0, 30)) {
      const rel = path.join(dirName, file);
      if (file.endsWith(".tf")) {
        assets.iac.push(rel);
      } else if (file.endsWith(".sh")) {
        assets.scripts.push(rel);
      } else if (/\.(ya?ml)$/i.test(file) && dirName !== "scripts") {
        assets.kubernetes.push(rel);
      }
    }
  }

  return assets;
}

/** Map discovered assets to the `recommendFor` keys used in the tool catalog. */
export function workspaceSignals(assets) {
  const signals = new Set(["*"]);
  const all = Object.values(assets)
    .flat()
    .map((p) => p.replace(/\\/g, "/").toLowerCase());
  const has = (re) => all.some((p) => re.test(p));
  const add = (cond, ...keys) => cond && keys.forEach((k) => signals.add(k));

  add(assets.cicd.length > 0, "cicd");
  add(has(/^\.github\/workflows\//), "github");
  add(has(/^\.gitlab-ci\.yml$/), "gitlab");
  add(has(/^\.circleci$/), "circleci");
  add(assets.docker.length > 0, "docker");
  add(assets.kubernetes.length > 0, "kubernetes");
  add(has(/(^|\/)chart\.ya?ml$/) || has(/^(charts|helm)\//), "helm");
  add(has(/(^|\/)helmfile\.ya?ml$/), "helmfile");
  add(has(/(^|\/)kustomization\.ya?ml$/), "kustomize");
  add(has(/(^|\/)skaffold\.ya?ml$/), "skaffold");
  add(has(/\.tf$/), "terraform");
  add(has(/terragrunt\.hcl$/), "terragrunt");
  add(has(/\.pkr\.hcl$/), "packer");
  add(has(/(^|\/)pulumi\.ya?ml$/), "pulumi");
  add(has(/(^|\/)(ansible\.cfg|site\.ya?ml|playbook[^/]*\.ya?ml)$/), "ansible");
  add(has(/(^|\/)(prometheus|alertmanager)[^/]*\.ya?ml$/), "prometheus");
  add(has(/(^|\/)package\.json$/), "node");
  add(has(/(^|\/)(requirements[^/]*\.txt|pyproject\.toml|setup\.py)$/), "python");
  add(has(/(^|\/)go\.mod$/), "go");
  add(has(/(^|\/)pom\.xml$/), "maven", "java");
  add(has(/(^|\/)build\.gradle(\.kts)?$/), "gradle", "java");
  add(has(/\.(csproj|fsproj|sln)$/), "dotnet");
  add(has(/(^|\/)makefile$/), "make");
  add(assets.scripts.length > 0, "shell");
  return signals;
}

function safeReadDir(dir) {
  try {
    return fs.readdirSync(dir);
  } catch {
    return [];
  }
}
