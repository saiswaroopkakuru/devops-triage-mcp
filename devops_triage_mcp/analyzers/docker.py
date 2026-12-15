"""Triage broken Docker builds, crashed/unhealthy containers, daemon issues, Dockerfiles, and Compose stacks."""

from __future__ import annotations

import os
import re

from ..runner import discover_workspace_assets, execute_devops_command
from ..signatures import extract_generic_error_lines, match_failure_signatures
from .automation import generate_automation_blueprint
from .cicd import read_text, rel_to

_INSPECT_FORMAT = (
    "Name={{.Name}} Image={{.Config.Image}} Status={{.State.Status}} ExitCode={{.State.ExitCode}} "
    "OOMKilled={{.State.OOMKilled}} Error={{.State.Error}} RestartCount={{.RestartCount}}"
)


def _resolve(path: str, root: str) -> str:
    return path if os.path.isabs(path) else os.path.join(root, path)


def triage_docker(
    cwd: str | None = None,
    container: str = "",
    logText: str = "",
    dockerfilePath: str = "",
    composePath: str = "",
    collectLive: bool = True,
) -> dict:
    target_dir = os.path.abspath(cwd or os.getcwd())
    diagnostics: list[dict] = []
    chunks: list[str] = [logText] if logText else []
    broken: list[dict] = []

    def record(res: dict) -> None:
        diagnostics.append({"command": res["command"], "ok": res["ok"], "exitCode": res["exitCode"]})

    def collect_container(name_or_id: str, summary: dict | None = None) -> None:
        summary = summary or {}
        inspect = execute_devops_command("docker", ["inspect", name_or_id, "--format", _INSPECT_FORMAT], cwd=target_dir, timeout_ms=8000)
        record(inspect)
        logs = execute_devops_command("docker", ["logs", "--tail", "100", name_or_id], cwd=target_dir, timeout_ms=8000)
        record(logs)
        line = inspect["stdout"].strip()
        exit_match = re.search(r"ExitCode=(-?\d+)", line)
        oom_match = re.search(r"OOMKilled=(true|false)", line, re.I)
        exit_code = int(exit_match.group(1)) if exit_match else None
        oom_killed = bool(oom_match and oom_match.group(1).lower() == "true")
        broken.append(
            {
                "name": summary.get("name") or name_or_id,
                "image": summary.get("image") or None,
                "status": summary.get("status") or line,
                "exitCode": exit_code,
                "oomKilled": oom_killed,
            }
        )
        marker = '"OOMKilled": true\nexit code 137' if oom_killed else (f"exit code {exit_code}" if exit_code is not None else "")
        chunks.append(f"Container {name_or_id} Inspect:\n{line}\n{marker}\nLogs:\n{logs['stdout']}\n{logs['stderr']}")

    # 1. Live Docker engine & container inspection
    if collectLive:
        info = execute_devops_command(
            "docker", ["version", "--format", "Client={{.Client.Version}} Server={{.Server.Version}}"], cwd=target_dir, timeout_ms=8000
        )
        record(info)
        if not info["ok"] and not info.get("missingBinary"):
            chunks.append(f"Docker Engine Error:\n{info['stderr']}\n{info['stdout']}")
        elif info["ok"]:
            if container:
                collect_container(container)
            else:
                ps = execute_devops_command(
                    "docker", ["ps", "-a", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}"], cwd=target_dir, timeout_ms=8000
                )
                record(ps)
                if ps["ok"] and ps["stdout"]:
                    for row in filter(None, re.split(r"\r?\n", ps["stdout"])):
                        cid, name, image, status = (row.split("\t") + ["", "", "", ""])[:4]
                        if re.search(r"Exited \(([1-9]\d*)\)|Restarting|unhealthy|Dead", status, re.I):
                            collect_container(name or cid, {"id": cid, "name": name, "image": image, "status": status})
                        if len(broken) >= 4:
                            break

    # 2. Static audit of Dockerfile & docker-compose.yml in the workspace
    assets = discover_workspace_assets(target_dir)
    findings: list[dict] = []
    dockerfiles = (
        [_resolve(dockerfilePath, target_dir)]
        if dockerfilePath
        else [os.path.join(target_dir, f) for f in assets["docker"] if re.search(r"dockerfile", f, re.I)]
    )
    for df in dockerfiles[:4]:
        if os.path.isfile(df):
            findings.extend(audit_dockerfile(rel_to(df, target_dir), read_text(df), target_dir))
    compose_files = (
        [_resolve(composePath, target_dir)]
        if composePath
        else [os.path.join(target_dir, f) for f in assets["docker"] if re.search(r"compose", f, re.I)]
    )
    for cf in compose_files[:3]:
        if os.path.isfile(cf):
            findings.extend(audit_compose_file(rel_to(cf, target_dir), read_text(cf)))

    combined = "\n\n".join(chunks)
    matches = match_failure_signatures(combined, domain="docker")
    generic = extract_generic_error_lines(combined)
    primary = matches[0] if matches else None
    target = broken[0] if broken else ({"name": container} if container else None)
    blueprint = generate_automation_blueprint(
        template=(primary or {}).get("automation", {}).get("template") or "docker-hardening",
        serviceName=(target or {}).get("name") or "app",
        failureId=(primary or {}).get("id") or "DOCKER_FAILURE",
    )

    if primary:
        failure_id, severity, title = primary["id"], primary["severity"], primary["title"]
    elif broken:
        failure_id = f"DOCKER_CONTAINER_EXIT_{broken[0]['exitCode'] if broken[0]['exitCode'] is not None else 'NONZERO'}"
        severity, title = "high", f"Container '{broken[0]['name']}' unhealthy/crashed ({broken[0]['status']})"
    elif generic:
        failure_id, severity, title = "DOCKER_BUILD_OR_RUNTIME_ERROR", "high", f"Docker error: {generic[0]['text'][:120]}"
    elif findings:
        failure_id, severity = "NO_ACTIVE_FAILURE_DETECTED", "medium"
        title = f"Detected {len(findings)} Dockerfile/Compose configuration risk(s)"
    else:
        failure_id, severity, title = "NO_ACTIVE_FAILURE_DETECTED", "info", "No broken Docker containers or build failures detected"

    if primary:
        explanation = primary["rootCause"]
    elif broken:
        explanation = (
            f"Container '{broken[0]['name']}' exited with code {broken[0]['exitCode']} (OOMKilled={str(broken[0]['oomKilled']).lower()}). "
            "Inspect captured container stderr lines for the fatal exception."
        )
    elif findings:
        explanation = " | ".join(f"{f['file']}: {f['issue']}" for f in findings)
    else:
        explanation = "No failing Docker daemon, container, or error log was detected."

    if broken:
        layer_default = "Docker :: Container Runtime Process"
    else:
        layer_default = "Docker :: Build & Engine"

    return {
        "domain": "docker",
        "healthy": not primary and not broken and not generic and not findings,
        "where": {
            "container": (target or {}).get("name") or None,
            "image": (target or {}).get("image") or None,
            "dockerfile": rel_to(dockerfiles[0], target_dir) if dockerfiles else None,
            "composeFile": rel_to(compose_files[0], target_dir) if compose_files else None,
            "layer": (primary or {}).get("layer") or (findings[0]["layer"] if findings else layer_default),
        },
        "what": {
            "failureId": failure_id,
            "severity": severity,
            "title": title,
            "brokenContainers": broken,
            "evidence": primary["evidence"] if primary else [f"L{e['lineNumber']}: {e['text']}" for e in generic[:5]],
            "secondaryFailures": [{"id": m["id"], "layer": m["layer"], "title": m["title"]} for m in matches[1:4]],
            "staticConfigIssues": findings,
        },
        "rootCause": {
            "explanation": explanation,
            "confidence": (primary or {}).get("confidence") or ("high" if broken else "low"),
            "verifyCommands": (primary or {}).get("verifyCommands")
            or [
                "docker ps -a",
                f"docker logs --tail 100 {container}" if container else "docker compose ps",
                f"docker inspect {container}" if container else "docker info",
            ],
        },
        "remediation": {
            "immediateSteps": (primary or {}).get("fixSteps")
            or (
                [f["fix"] for f in findings]
                if findings
                else [
                    "Provide `container` name, `logText` from `docker build`/`docker logs`, or point `cwd` to the "
                    "repository with the Dockerfile/Compose stack."
                ]
            )
        },
        "automation": {
            "strategy": (primary or {}).get("automation", {}).get("strategy")
            or "Harden images with LF line-ending enforcement, `init: true` signal forwarding, container healthchecks, "
            "and `service_healthy` Compose startup ordering.",
            "blueprint": blueprint,
        },
        "diagnosticsExecuted": diagnostics,
    }


def audit_dockerfile(file: str, content: str, root_dir: str) -> list[dict]:
    findings = []
    if not re.search(r"\bHEALTHCHECK\b", content, re.I):
        findings.append(
            {
                "file": file,
                "layer": "Docker :: Container Health Lifecycle",
                "issue": "Dockerfile has no `HEALTHCHECK` instruction; broken containers may appear `Up` while deadlocked.",
                "fix": "Add a `HEALTHCHECK` command or configure `healthcheck:` in `docker-compose.yml`.",
            }
        )

    # Entrypoint .sh script in the workspace with CRLF line endings
    entry = re.search(r"(?:ENTRYPOINT|CMD)\s*\[\s*\"([^\"]+\.sh)\"", content, re.I)
    if entry:
        script = os.path.basename(re.sub(r"^\.?/", "", entry.group(1)))
        candidate = os.path.join(root_dir, script)
        if os.path.exists(candidate):
            with open(candidate, "rb") as fh:
                raw = fh.read()
            if b"\r\n" in raw and not re.search(r"dos2unix|sed\s+-i\s+'s/\\r\$//'", content, re.I):
                findings.append(
                    {
                        "file": script,
                        "layer": "Docker :: Image Entrypoint / Windows CRLF Shebang",
                        "issue": f"Entrypoint script '{script}' contains Windows CRLF (\\r\\n) line endings, which triggers "
                        "Linux container exit code 127.",
                        "fix": "Convert script to LF line endings and add `*.sh text eol=lf` to `.gitattributes`.",
                    }
                )
        if not re.search(r"chmod\s+\+x", content, re.I):
            findings.append(
                {
                    "file": file,
                    "layer": "Docker :: Filesystem Permissions",
                    "issue": f"Dockerfile references shell entrypoint '{entry.group(1)}' without `RUN chmod +x`, risking exit code 126.",
                    "fix": f"Add `RUN chmod +x {entry.group(1)}` before switching to a non-root USER.",
                }
            )

    if re.search(r"^FROM\s+\S+:latest\b", content, re.I | re.M):
        findings.append(
            {
                "file": file,
                "layer": "Docker :: Base Image Reproducibility",
                "issue": "Dockerfile uses mutable `:latest` base image tag, risking sudden upstream breaking changes.",
                "fix": "Pin base image to a specific version + OS variant (e.g. `node:22-bookworm-slim`).",
            }
        )
    return findings


def audit_compose_file(file: str, content: str) -> list[dict]:
    findings = []
    if re.search(r"(localhost|127\.0\.0\.1):(5432|3306|6379|27017)", content, re.I):
        findings.append(
            {
                "file": file,
                "layer": "Docker :: Bridge Network / Inter-Container Service Discovery",
                "issue": "Compose environment variable points to `localhost`/`127.0.0.1` for a database/cache port; inside a "
                "container `localhost` is its own isolated namespace.",
                "fix": "Replace `localhost` with the Compose service hostname (e.g., `db:5432` or `redis:6379`).",
            }
        )
    if re.search(r"\bdepends_on:\s*\r?\n\s+-\s+\w+", content, re.M):
        findings.append(
            {
                "file": file,
                "layer": "Docker :: Compose Startup Ordering",
                "issue": "List-style `depends_on` only waits for container start, not DB/service readiness, causing startup "
                "connection race crashes.",
                "fix": "Use `depends_on: { db: { condition: service_healthy } }` paired with a service `healthcheck`.",
            }
        )
    return findings
