"""Safe DevOps command execution, environment inspection, and workspace discovery."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from .catalog import CATEGORIES, TOOL_CATALOG, get_tool, install_hint

IS_WINDOWS = sys.platform == "win32"
ALLOWED_BINARIES = {tool["binary"] for tool in TOOL_CATALOG}

# Permanently blocked catastrophic argument patterns, even when allowWrite=True.
PERMANENTLY_BLOCKED_PATTERNS = [
    re.compile(r"\bdelete\s+(namespace|ns)\s+(kube-system|default|kube-public)\b", re.I),
    re.compile(r"\bdelete\b.*--all\b", re.I),
    re.compile(r"\bsystem\s+prune\b.*(-a|--all|--volumes)", re.I),
    re.compile(r"\bdestroy\b.*-auto-approve", re.I),
    re.compile(r"\bpush\b.*(--force|-f)\b", re.I),
    re.compile(r"\breset\b.*--hard\b", re.I),
    re.compile(r"\bclean\b.*-fd", re.I),
]

# Commands whose output is a credential. Never returned through MCP, even with allowWrite=True.
SECRET_EXPOSURE_PATTERNS = [
    re.compile(r"^kubectl\b.*\bconfig\s+view\b.*--raw\b", re.I),
    re.compile(r"^(gh|glab)\b.*\bauth\s+token\b", re.I),
    re.compile(r"^(gh|glab)\b.*\bauth\s+status\b.*(--show-token|\s-t\b)", re.I),
    re.compile(r"^aws\b.*\b(ecr\s+get-login-password|sts\s+get-session-token|configure\s+(get|export-credentials))\b", re.I),
    re.compile(r"^az\b.*\baccount\s+get-access-token\b", re.I),
    re.compile(r"^gcloud\b.*\bauth\b.*\bprint-(access|identity)-token\b", re.I),
    re.compile(r"^vault\b.*\b(read|kv\s+get|token\s+create|print\s+token)\b", re.I),
]

# Characters that are safe inside a double-quoted argument passed through cmd.exe to a .cmd/.bat shim.
SAFE_CMD_SHIM_ARG = re.compile(r"^[\w\-.,:/\\=@+~*?#{}\[\] ]*$")

COMPOSE_FLAGS_WITH_VALUE = {
    "-f", "--file", "-p", "--project-name", "--env-file", "--profile", "--project-directory", "--ansi", "--progress",
}

STREAMING_REASON = (
    "Streaming flags (-f/--follow/-w/--watch) hang non-interactive MCP calls. "
    "Omit follow/watch and use --tail or --since instead."
)


def normalize_binary(binary) -> str:
    return re.sub(r"\.(exe|cmd|bat)$", "", os.path.basename(str(binary)), flags=re.I).lower()


def extract_subcommand_tokens(binary: str, args: list[str]) -> list[str]:
    """Strip leading global flags: `kubectl -n payments describe pod api-0` -> [describe, pod, api-0]."""
    flags_with_value = set((get_tool(binary) or {}).get("globalFlags") or [])
    tokens: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        # `docker compose -f x.yml -p app ps` -> [compose, ps]
        if tokens == ["compose"] and arg.startswith("-"):
            i += 2 if arg in COMPOSE_FLAGS_WITH_VALUE else 1
            continue
        if not tokens and arg.startswith("-"):
            if binary == "terraform" and arg.startswith("-chdir="):
                i += 1
            elif arg in ("--version", "-v"):
                tokens.append(arg)
                i += 1
            elif "=" in arg:
                i += 1
            elif arg in flags_with_value:
                i += 2
            else:
                i += 1
            continue
        tokens.append(arg)
        i += 1
    return tokens


def _streaming_violation(binary: str, sub_tokens: list[str], args: list[str]) -> str | None:
    long_follow = any(re.match(r"^--(follow|watch|watch-only)(=(true|1))?$", a, re.I) for a in args)
    short_follow = "logs" in sub_tokens and "logs" in args and "-f" in args[args.index("logs") + 1 :]
    kubectl_watch = binary == "kubectl" and "-w" in args
    return STREAMING_REASON if (long_follow or short_follow or kubectl_watch) else None


def _prefix_matches(prefixes, tokens) -> bool:
    return any(
        all(idx < len(tokens) and tokens[idx].lower() == token.lower() for idx, token in enumerate(prefix))
        for prefix in prefixes
    )


def check_command_policy(binary, args=None, allow_write: bool = False) -> dict:
    args = list(args or [])
    bin_name = normalize_binary(binary)
    tool = get_tool(bin_name)
    if not tool:
        return {
            "allowed": False,
            "reason": f"Binary '{binary}' is not in the DevOps allowlist. Read resource devops://catalog/tools "
            f"for the {len(ALLOWED_BINARIES)} supported CLIs.",
        }

    for arg in args:
        if not isinstance(arg, str):
            return {"allowed": False, "reason": "All command arguments must be strings."}
        if any(ch in arg for ch in ("\0", "\n", "\r")):
            return {"allowed": False, "reason": "Control characters/newlines are forbidden in arguments."}

    joined = " ".join([bin_name, *args])
    for pattern in PERMANENTLY_BLOCKED_PATTERNS:
        if pattern.search(joined):
            return {
                "allowed": False,
                "reason": f"Command blocked by permanent safety guardrail (/{pattern.pattern}/). "
                "Run destructive cluster/system deletions manually.",
            }
    for pattern in SECRET_EXPOSURE_PATTERNS:
        if pattern.search(joined):
            return {
                "allowed": False,
                "reason": "Command prints credentials or secret values, which are never returned through MCP. "
                "Run it in your own terminal.",
            }

    # The catalog's version probe is always safe.
    if tool.get("version") and args == tool["version"]:
        return {"allowed": True, "binary": bin_name, "isMutating": False}

    sub_tokens = extract_subcommand_tokens(bin_name, args)
    streaming = _streaming_violation(bin_name, sub_tokens, args)
    if streaming:
        return {"allowed": False, "reason": streaming}

    read_only = tool.get("readOnly") or []
    # Raw args cover flag-style read-only commands (`act --list`, `dotnet --info`).
    prefix_match = _prefix_matches(read_only, sub_tokens) or _prefix_matches(read_only, args)
    if not sub_tokens and not prefix_match:
        return {"allowed": False, "reason": f"Missing subcommand for '{bin_name}'."}

    blocked_arg = next(
        (b for b in tool.get("blockedArgs") or [] if any(a == b or a.startswith(f"{b}=") for a in args)), None
    )
    is_read_only = not blocked_arg and (bool(tool.get("anyArgs")) or prefix_match)

    # `git branch` with -d/-D/-m is mutating
    if bin_name == "git" and sub_tokens[:1] == ["branch"] and any(
        t in ("-d", "-D", "-m", "-M", "--delete") for t in sub_tokens
    ):
        is_read_only = False

    if is_read_only:
        return {"allowed": True, "binary": bin_name, "isMutating": False}

    what = (
        f"'{bin_name} ... {blocked_arg}' writes files or changes state"
        if blocked_arg
        else f"'{' '.join([bin_name, *sub_tokens[:2]])}' modifies state or is not a known read-only command"
    )
    if not tool.get("remediation"):
        return {
            "allowed": False,
            "isMutating": True,
            "reason": f"{what}. {tool['name']} is check/read-only in this server (even with allowWrite); "
            "run it in your own terminal.",
        }
    if not allow_write:
        return {
            "allowed": False,
            "isMutating": True,
            "reason": f"{what} and is blocked in read-only diagnostic mode. "
            "Pass allowWrite=true only when executing an approved fix.",
        }
    return {"allowed": True, "binary": bin_name, "isMutating": True}


def parse_command_string(command_line) -> dict:
    """Tokenize a CLI command string into binary + args while rejecting shell chaining."""
    if not isinstance(command_line, str) or not command_line.strip():
        raise ValueError("Command string cannot be empty.")

    tokens: list[str] = []
    current = ""
    quote = None
    i = 0
    n = len(command_line)
    while i < n:
        ch = command_line[i]
        nxt = command_line[i + 1] if i + 1 < n else ""
        if quote:
            if ch == "\\" and nxt in (quote, "\\"):
                current += nxt
                i += 2
                continue
            if ch == quote:
                quote = None
            else:
                current += ch
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            continue
        if ch in (";", "|", "`", ">", "<") or (ch == "&" and nxt == "&") or (ch == "$" and nxt == "("):
            raise ValueError(
                f"Shell operator near '{ch}{nxt}' is not permitted. Execute single DevOps CLI commands "
                "directly without shell chaining or pipes."
            )
        if ch.isspace():
            if current:
                tokens.append(current)
                current = ""
            i += 1
            continue
        current += ch
        i += 1

    if quote:
        raise ValueError(f"Unclosed quote ({quote}) in command string.")
    if current:
        tokens.append(current)
    if not tokens:
        raise ValueError("No command tokens parsed.")
    return {"binary": tokens[0], "args": tokens[1:]}


# -- executable resolution -------------------------------------------------
def build_path_index(env=None) -> dict[str, list[str]]:
    """Lowercase name -> candidate paths, in PATH (and PATHEXT) order.

    Only absolute PATH entries are used, so a binary planted in the analyzed repo (cwd) is never run.
    """
    env = env if env is not None else os.environ
    exts = (
        [e.lower() for e in (env.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD").split(";") if e.lower() in (".com", ".exe", ".bat", ".cmd")]
        if IS_WINDOWS
        else [""]
    )
    dirs = [d.strip().strip('"') for d in (env.get("PATH") or env.get("Path") or "").split(os.pathsep)]
    index: dict[str, list[str]] = {}
    for directory in dirs:
        if not directory or not os.path.isabs(directory):
            continue
        best: dict[str, tuple[int, str]] = {}
        for file in _safe_listdir(directory):
            if IS_WINDOWS:
                lower = file.lower()
                ext = os.path.splitext(lower)[1]
                if ext not in exts:
                    continue
                name, rank = lower[: -len(ext)], exts.index(ext)
            else:
                name, rank = file, 0
            if name not in best or rank < best[name][0]:
                best[name] = (rank, os.path.join(directory, file))
        for name, (_, full) in best.items():
            index.setdefault(name, []).append(full)
    return index


def resolve_executable(binary: str, index=None) -> str | None:
    index = index if index is not None else build_path_index()
    for candidate in index.get(binary.lower() if IS_WINDOWS else binary, []):
        if IS_WINDOWS or (os.path.isfile(candidate) and os.access(candidate, os.X_OK)):
            return candidate
    return None


def build_invocation(resolved: str, args: list[str]):
    """Return (argv-or-cmdline, error). Windows .cmd/.bat shims (az, gcloud, npm) go through cmd.exe safely."""
    if IS_WINDOWS and re.search(r"\.(cmd|bat)$", resolved, re.I):
        unsafe = next((a for a in args if not SAFE_CMD_SHIM_ARG.match(a)), None)
        if unsafe is not None:
            return None, (
                f"Argument '{unsafe}' contains characters that are unsafe to pass through cmd.exe to "
                f"{os.path.basename(resolved)}."
            )
        line = " ".join(f'"{a}"' for a in [resolved, *args])
        # A string command line is handed to CreateProcess verbatim, so cmd.exe sees exactly this quoting.
        return f'"{os.environ.get("ComSpec", "cmd.exe")}" /d /s /c "{line}"', None
    return [resolved, *args], None


def _run_process(invocation, cwd: str, timeout_s: float, env: dict):
    """Run a process; returns (returncode|None, stdout, stderr, timed_out, missing)."""
    try:
        proc = subprocess.run(
            invocation,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout_s,
            creationflags=subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0,
        )
        return proc.returncode, _decode(proc.stdout), _decode(proc.stderr), False, False
    except subprocess.TimeoutExpired as exc:
        return None, _decode(exc.stdout), _decode(exc.stderr), True, False
    except FileNotFoundError:
        return 127, "", "", False, True
    except OSError as exc:
        return 1, "", str(exc), False, False


def _decode(data) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    return data.decode("utf-8", errors="replace")


def _child_env() -> dict:
    env = dict(os.environ)
    env.update(
        {
            "NO_COLOR": "1",
            "GH_PAGER": "",
            "GIT_PAGER": "",
            "PAGER": "",
            "AWS_PAGER": "",
            "GIT_TERMINAL_PROMPT": "0",
            "GOTOOLCHAIN": os.environ.get("GOTOOLCHAIN", "local"),
            "PYTHONIOENCODING": "utf-8",
        }
    )
    return env


def truncate_output(text: str, max_chars: int) -> str:
    if not text or len(text) <= max_chars:
        return text or ""
    half = max_chars // 2
    return f"{text[:half]}\n... [truncated {len(text) - max_chars} chars] ...\n{text[-half:]}"


def execute_devops_command(
    binary,
    args=None,
    cwd: str | None = None,
    timeout_ms: int = 25000,
    allow_write: bool = False,
    max_output_chars: int = 32000,
    path_index=None,
) -> dict:
    args = list(args or [])
    policy = check_command_policy(binary, args, allow_write=allow_write)
    if not policy["allowed"]:
        return {
            "ok": False,
            "blocked": True,
            "binary": binary,
            "args": args,
            "command": " ".join([str(binary), *args]).strip(),
            "exitCode": None,
            "durationMs": 0,
            "stdout": "",
            "stderr": policy["reason"],
        }

    bin_name = policy["binary"]
    final_args = list(args)
    # Ensure docker events doesn't block indefinitely if `--until` wasn't supplied
    if bin_name == "docker" and extract_subcommand_tokens(bin_name, final_args)[:1] == ["events"] and not any(
        a.startswith("--until") for a in final_args
    ):
        at = final_args.index("events") + 1
        final_args[at:at] = ["--since", "30m", "--until", "0s"]

    resolved_cwd = cwd if cwd and os.path.isdir(cwd) else os.getcwd()
    common = {
        "blocked": False,
        "isMutating": policy["isMutating"],
        "binary": bin_name,
        "args": final_args,
        "command": " ".join([bin_name, *final_args]),
        "cwd": resolved_cwd,
    }

    resolved = resolve_executable(bin_name, path_index if path_index is not None else build_path_index())
    if not resolved:
        return {
            **common,
            "ok": False,
            "missingBinary": True,
            "timedOut": False,
            "exitCode": 127,
            "durationMs": 0,
            "stdout": "",
            "stderr": f"CLI '{bin_name}' is not installed or not found on PATH.",
            "installHint": install_hint(get_tool(bin_name)),
        }

    invocation, error = build_invocation(resolved, final_args)
    if error:
        return {
            **common,
            "ok": False,
            "blocked": True,
            "missingBinary": False,
            "timedOut": False,
            "exitCode": None,
            "durationMs": 0,
            "stdout": "",
            "stderr": error,
        }

    started = time.monotonic()
    code, stdout, stderr, timed_out, missing = _run_process(invocation, resolved_cwd, timeout_ms / 1000, _child_env())
    duration_ms = int((time.monotonic() - started) * 1000)
    if missing:
        err_text = f"CLI '{bin_name}' is not installed or not found on PATH."
    elif timed_out:
        err_text = f"Command timed out after {timeout_ms}ms. {stderr}"
    else:
        err_text = stderr if stderr or code == 0 else f"Command failed with exit code {code}"
    return {
        **common,
        "ok": code == 0 and not timed_out,
        "missingBinary": missing,
        "timedOut": timed_out,
        "resolvedPath": resolved,
        "exitCode": code if code is not None else 1,
        "durationMs": duration_ms,
        "stdout": truncate_output(stdout, max_output_chars),
        "stderr": truncate_output(err_text, max_output_chars),
    }


# -- environment inspection ------------------------------------------------
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _first_line(text: str) -> str:
    for line in _ANSI.sub("", text or "").splitlines():
        if line.strip():
            return line.strip()[:160]
    return ""


# Live reachability probes, run only when the CLI is installed.
CONNECTIVITY_PROBES = [
    {"binary": "docker", "target": "Docker daemon", "args": ["info", "--format", "{{.ServerVersion}}"]},
    {"binary": "podman", "target": "Podman machine/service", "args": ["info", "--format", "{{.Host.Os}}"]},
    {"binary": "kubectl", "target": "Kubernetes cluster", "args": ["cluster-info", "--request-timeout=5s"]},
    {"binary": "gh", "target": "GitHub auth", "args": ["auth", "status"]},
]


def inspect_devops_environment(cwd: str | None = None, categories=None, check_connectivity: bool = True) -> dict:
    """Check every catalog CLI: installed (PATH), version/health, live reachability,
    install hints for what's missing, and which missing tools this workspace needs."""
    target_dir = os.path.abspath(cwd or os.getcwd())
    path_index = build_path_index()
    # Probe versions from a neutral directory so repo config can't trigger downloads or hooks.
    probe_dir = tempfile.gettempdir()
    categories = list(categories or [])
    selected = [t for t in TOOL_CATALOG if not categories or t["category"] in categories]

    def probe(tool: dict) -> dict:
        entry = {"binary": tool["binary"], "name": tool["name"], "category": tool["category"]}
        resolved = resolve_executable(tool["binary"], path_index)
        if not resolved:
            return {**entry, "installed": False, "healthy": False, "summary": "not installed", "install": install_hint(tool)}
        if not tool.get("version"):
            return {**entry, "installed": True, "healthy": True, "path": resolved, "summary": "installed"}
        res = execute_devops_command(tool["binary"], tool["version"], cwd=probe_dir, timeout_ms=15000, path_index=path_index)
        summary = (
            _first_line(res["stdout"] or res["stderr"])
            if res["ok"]
            else _first_line(res["stderr"] or res["stdout"]) or f"exit {res['exitCode']}"
        )
        return {**entry, "installed": True, "healthy": res["ok"], "path": resolved, "summary": summary}

    with ThreadPoolExecutor(max_workers=16) as pool:
        tools = list(pool.map(probe, selected))

    installed = {t["binary"] for t in tools if t["installed"]}
    connectivity = []
    if check_connectivity:
        probes = [p for p in CONNECTIVITY_PROBES if p["binary"] in installed]

        def reach(p: dict) -> dict:
            res = execute_devops_command(p["binary"], p["args"], cwd=target_dir, timeout_ms=10000, path_index=path_index)
            text = (res["stdout"] or res["stderr"]) if res["ok"] else (res["stderr"] or res["stdout"])
            return {"target": p["target"], "command": res["command"], "reachable": res["ok"], "summary": _first_line(text)}

        with ThreadPoolExecutor(max_workers=4) as pool:
            connectivity = list(pool.map(reach, probes))

    assets = discover_workspace_assets(target_dir)
    signals = workspace_signals(assets)
    recommendations = []
    for tool in selected:
        if tool["binary"] in installed:
            continue
        needs = [s for s in tool.get("recommendFor") or [] if s in signals]
        if needs:
            recommendations.append(
                {
                    "binary": tool["binary"],
                    "name": tool["name"],
                    "why": "Needed for any repository." if "*" in needs else f"Workspace contains {', '.join(needs)} assets.",
                    "install": install_hint(tool),
                }
            )

    by_category: dict[str, dict] = {}
    for tool in tools:
        bucket = by_category.setdefault(
            tool["category"], {"label": CATEGORIES[tool["category"]], "installed": [], "missing": []}
        )
        bucket["installed" if tool["installed"] else "missing"].append(tool["binary"])

    return {
        "cwd": target_dir,
        "platform": sys.platform,
        "summary": {
            "checked": len(tools),
            "installed": len(installed),
            "healthy": sum(1 for t in tools if t["healthy"]),
            "unhealthy": [t["binary"] for t in tools if t["installed"] and not t["healthy"]],
            "missing": len(tools) - len(installed),
            "recommendedToInstall": [r["binary"] for r in recommendations],
        },
        "byCategory": by_category,
        "recommendations": recommendations,
        "connectivity": connectivity,
        "tools": tools,
        "assets": assets,
        "workspaceSignals": sorted(s for s in signals if s != "*"),
    }


# -- workspace discovery ---------------------------------------------------
_CICD_FILES = {".gitlab-ci.yml", "jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml", ".circleci", ".drone.yml", ".tekton"}
_SUBDIRS = ["k8s", "kubernetes", "manifests", "deploy", "deployments", "charts", "helm", "infra", "terraform", "iac", "scripts"]


def discover_workspace_assets(root_dir: str) -> dict:
    assets = {"cicd": [], "docker": [], "kubernetes": [], "iac": [], "config": [], "build": [], "scripts": []}
    if not os.path.exists(root_dir):
        return assets

    for entry in _safe_listdir(os.path.join(root_dir, ".github", "workflows")):
        if re.search(r"\.ya?ml$", entry, re.I):
            assets["cicd"].append(os.path.join(".github", "workflows", entry))

    for name in _safe_listdir(root_dir):
        lower = name.lower()
        if lower in _CICD_FILES:
            assets["cicd"].append(name)
        if (
            lower.startswith("dockerfile")
            or lower.endswith(".dockerfile")
            or re.match(r"^docker-compose.*\.ya?ml$", lower)
            or re.match(r"^compose.*\.ya?ml$", lower)
            or lower == ".dockerignore"
        ):
            assets["docker"].append(name)
        if re.match(r"^(chart|helmfile|skaffold|kustomization)\.ya?ml$", lower):
            assets["kubernetes"].append(name)
        if lower.endswith(".tf") or lower == "terragrunt.hcl" or lower.endswith(".pkr.hcl") or re.match(r"^pulumi\.ya?ml$", lower):
            assets["iac"].append(name)
        if re.match(r"^(ansible\.cfg|site\.ya?ml|playbook.*\.ya?ml|prometheus.*\.ya?ml|alertmanager.*\.ya?ml)$", lower):
            assets["config"].append(name)
        if re.match(
            r"^(package\.json|go\.mod|pom\.xml|build\.gradle(\.kts)?|requirements.*\.txt|pyproject\.toml|setup\.py|makefile|cargo\.toml)$",
            lower,
        ) or re.search(r"\.(csproj|fsproj|sln)$", lower):
            assets["build"].append(name)
        if lower.endswith(".sh"):
            assets["scripts"].append(name)

    # Common deploy / infra subdirectories, one level deep
    for dir_name in _SUBDIRS:
        sub_dir = os.path.join(root_dir, dir_name)
        if not os.path.isdir(sub_dir):
            continue
        for file in _safe_listdir(sub_dir)[:30]:
            rel = os.path.join(dir_name, file)
            if file.endswith(".tf"):
                assets["iac"].append(rel)
            elif file.endswith(".sh"):
                assets["scripts"].append(rel)
            elif re.search(r"\.ya?ml$", file, re.I) and dir_name != "scripts":
                assets["kubernetes"].append(rel)
    return assets


def workspace_signals(assets: dict) -> set[str]:
    """Map discovered assets to the `recommendFor` keys used in the tool catalog."""
    signals = {"*"}
    paths = [p.replace("\\", "/").lower() for bucket in assets.values() for p in bucket]

    def has(pattern: str) -> bool:
        regex = re.compile(pattern)
        return any(regex.search(p) for p in paths)

    rules = [
        (bool(assets["cicd"]), ["cicd"]),
        (has(r"^\.github/workflows/"), ["github"]),
        (has(r"^\.gitlab-ci\.yml$"), ["gitlab"]),
        (has(r"^\.circleci$"), ["circleci"]),
        (bool(assets["docker"]), ["docker"]),
        (bool(assets["kubernetes"]), ["kubernetes"]),
        (has(r"(^|/)chart\.ya?ml$") or has(r"^(charts|helm)/"), ["helm"]),
        (has(r"(^|/)helmfile\.ya?ml$"), ["helmfile"]),
        (has(r"(^|/)kustomization\.ya?ml$"), ["kustomize"]),
        (has(r"(^|/)skaffold\.ya?ml$"), ["skaffold"]),
        (has(r"\.tf$"), ["terraform"]),
        (has(r"terragrunt\.hcl$"), ["terragrunt"]),
        (has(r"\.pkr\.hcl$"), ["packer"]),
        (has(r"(^|/)pulumi\.ya?ml$"), ["pulumi"]),
        (has(r"(^|/)(ansible\.cfg|site\.ya?ml|playbook[^/]*\.ya?ml)$"), ["ansible"]),
        (has(r"(^|/)(prometheus|alertmanager)[^/]*\.ya?ml$"), ["prometheus"]),
        (has(r"(^|/)package\.json$"), ["node"]),
        (has(r"(^|/)(requirements[^/]*\.txt|pyproject\.toml|setup\.py)$"), ["python"]),
        (has(r"(^|/)go\.mod$"), ["go"]),
        (has(r"(^|/)pom\.xml$"), ["maven", "java"]),
        (has(r"(^|/)build\.gradle(\.kts)?$"), ["gradle", "java"]),
        (has(r"\.(csproj|fsproj|sln)$"), ["dotnet"]),
        (has(r"(^|/)makefile$"), ["make"]),
        (bool(assets["scripts"]), ["shell"]),
    ]
    for condition, keys in rules:
        if condition:
            signals.update(keys)
    return signals


def _safe_listdir(directory: str) -> list[str]:
    try:
        return os.listdir(directory)
    except OSError:
        return []
