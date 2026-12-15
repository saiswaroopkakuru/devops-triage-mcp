import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { getTool, installHint } from "../catalog/tools.js";
import { buildInvocation, buildPathIndex, resolveExecutable } from "./runner.js";

/**
 * Installs one catalog tool with the OS package manager.
 * Package IDs come only from the catalog, never from caller input, so nothing user-supplied
 * reaches the installer's argv. Without confirm=true it only returns the plan.
 */

const LINUX_APT = /^sudo apt-get install -y ([\w.+-]+(?: [\w.+-]+)*)$/;
const PIPX = /^pipx install( --include-deps)? ([\w-]+)$/;

const REGISTRY_PATH_KEYS = [
  "HKCU\\Environment",
  "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"
];

function readRegistryPath(key) {
  const reg = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "reg.exe");
  try {
    const out = execFileSync(reg, ["query", key, "/v", "Path"], { encoding: "utf8", windowsHide: true, timeout: 5000 });
    const value = out.match(/^\s*Path\s+REG_(?:EXPAND_)?SZ\s+(.*)$/im)?.[1] || "";
    return value.replace(/%([^%]+)%/g, (m, name) => process.env[name] ?? m).split(";");
  } catch {
    return [];
  }
}

/**
 * Installers update the user/machine PATH in the registry, which a running process never sees.
 * Append any new absolute entries (plus winget's Links dir) to this server's PATH so the tool is
 * usable without restarting the MCP client.
 */
function refreshProcessPath() {
  if (process.platform !== "win32") {
    return;
  }
  const links = process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, "Microsoft", "WinGet", "Links") : null;
  const candidates = [...REGISTRY_PATH_KEYS.flatMap(readRegistryPath), links]
    .map((d) => (d || "").replace(/^"|"$/g, "").trim())
    .filter((d) => d && path.isAbsolute(d) && fs.existsSync(d));
  const key = process.env.PATH !== undefined ? "PATH" : "Path";
  const current = (process.env[key] || "").split(path.delimiter);
  const known = new Set(current.map((p) => p.toLowerCase().replace(/\\$/, "")));
  const added = candidates.filter((d) => {
    const norm = d.toLowerCase().replace(/\\$/, "");
    return !known.has(norm) && known.add(norm);
  });
  if (added.length) {
    process.env[key] = [...current, ...added].filter(Boolean).join(path.delimiter);
  }
}

/** Pick the package-manager command for this OS. Returns { manager, binary, args } or { manual }. */
export function planInstall(tool, platform = process.platform, pathIndex = buildPathIndex()) {
  const { winget, brew, linux } = tool.install || {};
  const has = (bin) => Boolean(resolveExecutable(bin, pathIndex));

  if (platform === "win32" && winget && has("winget")) {
    return {
      manager: "winget",
      binary: "winget",
      args: [
        "install", "--id", winget, "-e", "--source", "winget",
        "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity", "--silent"
      ]
    };
  }
  if (platform === "darwin" && brew && has("brew")) {
    return { manager: "brew", binary: "brew", args: ["install", ...brew.split(" ")] };
  }
  const pipx = linux && linux.match(PIPX);
  if (pipx && has("pipx")) {
    return { manager: "pipx", binary: "pipx", args: ["install", ...(pipx[1] ? ["--include-deps"] : []), pipx[2]] };
  }
  const apt = platform === "linux" && linux && linux.match(LINUX_APT);
  if (apt && has("sudo") && has("apt-get")) {
    // -n: fail fast instead of hanging on a password prompt
    return { manager: "apt-get", binary: "sudo", args: ["-n", "apt-get", "install", "-y", ...apt[1].split(" ")] };
  }
  return { manual: installHint(tool, platform) };
}

function cleanOutput(text, maxLines = 20) {
  return (text || "")
    .split(/[\r\n]+/)
    .map((l) => l.replace(/[^\x20-\x7E]/g, "").trim())
    .filter((l) => l && !/^[-\\|/ ]+$/.test(l) && !/^[\d.]+\s*(KB|MB|GB)\s*\/\s*[\d.]+\s*(KB|MB|GB)$/i.test(l))
    .slice(-maxLines)
    .join("\n");
}

function run(binary, args, timeoutMs) {
  const resolved = resolveExecutable(binary);
  const invocation = buildInvocation(resolved, args);
  if (invocation.error) {
    return Promise.resolve({ ok: false, exitCode: null, output: invocation.error, timedOut: false });
  }
  return new Promise((resolve) => {
    execFile(
      invocation.file,
      invocation.args,
      {
        ...invocation.options,
        cwd: os.homedir(),
        timeout: timeoutMs,
        maxBuffer: 16 * 1024 * 1024,
        windowsHide: true,
        env: { ...process.env, NO_COLOR: "1", HOMEBREW_NO_AUTO_UPDATE: "1", DEBIAN_FRONTEND: "noninteractive" }
      },
      (error, stdout = "", stderr = "") => {
        resolve({
          ok: error === null,
          exitCode: error === null ? 0 : typeof error.code === "number" ? error.code : 1,
          timedOut: Boolean(error && error.killed),
          output: cleanOutput(`${stdout}\n${stderr}`)
        });
      }
    );
  });
}

export async function installDevOpsTool(binary, { confirm = false, timeoutMs = 600000 } = {}) {
  const tool = getTool(String(binary || "").toLowerCase());
  if (!tool) {
    return { ok: false, error: `'${binary}' is not in the DevOps tool catalog. Read devops://catalog/tools for valid names.` };
  }

  refreshProcessPath();
  const pathIndex = buildPathIndex();
  const existing = resolveExecutable(tool.binary, pathIndex);
  if (existing) {
    return { ok: true, binary: tool.binary, name: tool.name, status: "already-installed", path: existing };
  }

  const plan = planInstall(tool, process.platform, pathIndex);
  if (plan.manual) {
    return {
      ok: false,
      binary: tool.binary,
      name: tool.name,
      status: "manual-install-required",
      reason: "No supported package manager can install this tool here.",
      instructions: plan.manual
    };
  }

  const command = [plan.binary, ...plan.args].join(" ");
  if (!confirm) {
    return {
      ok: true,
      binary: tool.binary,
      name: tool.name,
      status: "plan",
      manager: plan.manager,
      command,
      next: "Ask the user to approve this install, then call devops_install_tool again with confirm=true.",
      notes:
        process.platform === "win32"
          ? ["Some installers (Docker Desktop, AWS CLI, Azure CLI) show a Windows UAC prompt that the user must accept."]
          : []
    };
  }

  const limit = Math.min(Math.max(Number(timeoutMs) || 600000, 60000), 1800000);
  const startedAt = Date.now();
  const result = await run(plan.binary, plan.args, limit);

  refreshProcessPath();
  const installedPath = resolveExecutable(tool.binary);
  const verify = installedPath && tool.version
    ? await run(tool.binary, tool.version || [], 15000).then((r) => r.output.split("\n")[0] || "installed")
    : null;

  return {
    ok: result.ok || Boolean(installedPath),
    binary: tool.binary,
    name: tool.name,
    status: installedPath ? "installed" : result.ok ? "installed-restart-needed" : result.timedOut ? "timed-out" : "failed",
    manager: plan.manager,
    command,
    exitCode: result.exitCode,
    durationMs: Date.now() - startedAt,
    path: installedPath,
    version: tool.version ? verify : null,
    note:
      !installedPath && result.ok
        ? "Install finished but the tool is not on this server's PATH yet. Restart the MCP client (Claude Code / Cursor / Codex) to pick up the new PATH."
        : undefined,
    output: result.output
  };
}
