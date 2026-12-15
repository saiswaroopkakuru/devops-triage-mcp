"""Triage broken CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, or raw pipeline logs)."""

from __future__ import annotations

import json
import os
import re

from ..runner import discover_workspace_assets, execute_devops_command
from ..signatures import extract_generic_error_lines, match_failure_signatures
from .automation import generate_automation_blueprint


def dedupe_by_id(items: list[dict]) -> list[dict]:
    seen: set = set()
    out = []
    for item in items:
        if item["id"] not in seen:
            seen.add(item["id"])
            out.append(item)
    return out


def read_text(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def rel_to(path: str, root: str) -> str:
    rel = os.path.relpath(path, root)
    return rel if rel and not rel.startswith("..") else os.path.basename(path)


def triage_cicd(cwd: str | None = None, logText: str = "", workflowPath: str = "", runId: str = "", collectLive: bool = True) -> dict:
    target_dir = os.path.abspath(cwd or os.getcwd())
    collected: list[dict] = []
    chunks: list[str] = [logText] if logText else []

    def record(res: dict) -> None:
        collected.append({"command": res["command"], "ok": res["ok"], "exitCode": res["exitCode"]})

    # 1. Live collection via GitHub CLI (`gh`) when enabled and available
    if collectLive:
        if runId:
            view = execute_devops_command("gh", ["run", "view", str(runId), "--log-failed"], cwd=target_dir, timeout_ms=15000)
            record(view)
            if view["stdout"] or view["stderr"]:
                chunks.append(f"{view['stdout']}\n{view['stderr']}")
        elif not logText:
            listing = execute_devops_command(
                "gh",
                ["run", "list", "--limit", "5", "--json", "databaseId,name,workflowName,conclusion,status,headBranch,event"],
                cwd=target_dir,
                timeout_ms=10000,
            )
            record(listing)
            if listing["ok"] and listing["stdout"]:
                try:
                    runs = json.loads(listing["stdout"])
                    failed = next((r for r in runs if r.get("conclusion") in ("failure", "timed_out")), None)
                    if failed:
                        logs = execute_devops_command(
                            "gh", ["run", "view", str(failed["databaseId"]), "--log-failed"], cwd=target_dir, timeout_ms=15000
                        )
                        record(logs)
                        chunks.append(
                            f"GitHub Actions Failed Run #{failed['databaseId']} ({failed.get('workflowName')} / "
                            f"{failed.get('name')} on {failed.get('headBranch')}):\n{logs['stdout']}\n{logs['stderr']}"
                        )
                except (ValueError, TypeError, KeyError, AttributeError):
                    chunks.append(listing["stdout"])

    # 2. Inspect workflow files in the workspace or the explicit workflowPath
    assets = discover_workspace_assets(target_dir)
    if workflowPath:
        candidate_files = [workflowPath if os.path.isabs(workflowPath) else os.path.join(target_dir, workflowPath)]
    else:
        candidate_files = [os.path.join(target_dir, rel) for rel in assets["cicd"]]

    static_findings: list[dict] = []
    for file_path in candidate_files[:8]:
        if os.path.isfile(file_path):
            static_findings.extend(audit_workflow_config(rel_to(file_path, target_dir), read_text(file_path)))

    combined = "\n\n".join(chunks)
    location = extract_pipeline_location(combined, candidate_files, target_dir)
    matches = dedupe_by_id(
        [
            *match_failure_signatures(combined, domain="cicd"),
            *match_failure_signatures(combined, domain="docker"),
            *match_failure_signatures(combined, domain="kubernetes"),
        ]
    )
    generic = extract_generic_error_lines(combined)

    primary = matches[0] if matches else None
    template = (primary or {}).get("automation", {}).get("template") or "preflight-gate"
    blueprint = generate_automation_blueprint(template=template, failureId=(primary or {}).get("id") or "CICD_PIPELINE_FAILURE")

    if primary:
        failure_id, severity, title = primary["id"], primary["severity"], primary["title"]
    elif generic:
        failure_id, severity, title = "CICD_UNCLASSIFIED_STEP_ERROR", "high", f"Pipeline step failed ({generic[0]['text'][:120]})"
    elif static_findings:
        failure_id, severity = "NO_ACTIVE_FAILURE_DETECTED", "medium"
        title = f"Detected {len(static_findings)} CI/CD workflow risk(s) in configuration"
    else:
        failure_id, severity, title = "NO_ACTIVE_FAILURE_DETECTED", "info", "No broken CI/CD run or error signature detected"

    if primary:
        explanation = primary["rootCause"]
    elif generic:
        explanation = (
            "A pipeline command exited non-zero. Inspect the earliest error line above the exit code marker, "
            "as subsequent step errors are usually downstream cascades."
        )
    elif static_findings:
        explanation = " | ".join(f"{f['file']}: {f['issue']}" for f in static_findings)
    else:
        explanation = "No failure log or failing GitHub Actions run was found."

    if primary:
        steps = primary["fixSteps"]
    elif static_findings:
        steps = [f["fix"] for f in static_findings]
    else:
        steps = [
            "Pass the failing CI log text (`logText`), workflow file (`workflowPath`), or GitHub Actions `runId` "
            "to pinpoint the failing step."
        ]

    return {
        "domain": "cicd",
        "healthy": not primary and not generic and not static_findings,
        "where": {
            "provider": location["provider"],
            "workflowFile": location["workflowFile"] or (assets["cicd"][0] if assets["cicd"] else None),
            "job": location["job"],
            "step": location["step"],
            "failingCommand": location["failingCommand"],
            "layer": (primary or {}).get("layer") or (static_findings[0]["layer"] if static_findings else "CI/CD :: Pipeline Execution"),
        },
        "what": {
            "failureId": failure_id,
            "severity": severity,
            "title": title,
            "exitCode": location["exitCode"],
            "evidence": primary["evidence"] if primary else [f"L{e['lineNumber']}: {e['text']}" for e in generic[:5]],
            "secondaryFailures": [{"id": m["id"], "layer": m["layer"], "title": m["title"]} for m in matches[1:4]],
            "staticConfigIssues": static_findings,
        },
        "rootCause": {
            "explanation": explanation,
            "confidence": (primary or {}).get("confidence") or ("medium" if generic else "low"),
            "verifyCommands": (primary or {}).get("verifyCommands") or ["gh run list --limit 5", "gh run view --log-failed", "git status"],
        },
        "remediation": {"immediateSteps": steps},
        "automation": {
            "strategy": (primary or {}).get("automation", {}).get("strategy")
            or "Add a fail-fast DevOps preflight stage and concurrency serialization to catch config/secret/lockfile "
            "errors before build & deploy stages.",
            "blueprint": blueprint,
        },
        "diagnosticsExecuted": collected,
    }


def extract_pipeline_location(log_text: str, candidate_files: list[str], target_dir: str) -> dict:
    provider = "Generic CI/CD"
    if re.search(r"##\[group\]|##\[error\]|Runner\.Worker|actions/", log_text, re.I) or any(".github" in f for f in candidate_files):
        provider = "GitHub Actions"
    elif re.search(r"gitlab-runner|Running with gitlab-runner", log_text, re.I) or any(f.endswith(".gitlab-ci.yml") for f in candidate_files):
        provider = "GitLab CI"
    elif re.search(r"Jenkins|\[Pipeline\]", log_text, re.I) or any(re.search(r"jenkinsfile$", f, re.I) for f in candidate_files):
        provider = "Jenkins"

    # `gh run view --log-failed` formats lines as: `<job>\t<step>\t<timestamp> <line>`
    job = step = None
    tab = re.search(r"^([^\t\r\n]+)\t([^\t\r\n]+)\t\d{4}-\d{2}-\d{2}T", log_text, re.M)
    if tab:
        job, step = tab.group(1).strip(), tab.group(2).strip()
    if not job:
        m = re.search(r"\b(?:Job|Stage)\s+['\"]?([A-Za-z0-9_./ -]+)['\"]?\s+(?:failed|error)", log_text, re.I)
        if m:
            job = m.group(1).strip()
    if not step:
        m = (
            re.search(r"##\[group\]Run\s+([^\r\n]+)", log_text)
            or re.search(r"Step\s+['\"]?([^'\"\r\n]+)['\"]?\s+failed", log_text, re.I)
            or re.search(r"\[Pipeline\]\s*\{\s*\(([^)]+)\)", log_text)
        )
        if m:
            step = m.group(1).strip()

    cmd = re.search(r"\$\s+([^\r\n]+)", log_text) or re.search(
        r"Run\s+((?:npm|pnpm|yarn|docker|kubectl|helm|terraform|pytest|go|cargo|mvn|gradle)\s+[^\r\n]+)", log_text
    )
    exit_match = re.search(r"exit code (\d+)", log_text, re.I)
    rel_files = [rel_to(f, target_dir) for f in candidate_files if os.path.exists(f)]
    return {
        "provider": provider,
        "workflowFile": rel_files[0] if rel_files else None,
        "job": job,
        "step": step,
        "failingCommand": cmd.group(1).strip()[:180] if cmd else None,
        "exitCode": int(exit_match.group(1)) if exit_match else None,
    }


def audit_workflow_config(file: str, content: str) -> list[dict]:
    findings = []
    uses_oidc = re.search(r"aws-actions/configure-aws-credentials|google-github-actions/auth|azure/login", content, re.I)
    if uses_oidc and not re.search(r"id-token:\s*write", content, re.I):
        findings.append(
            {
                "file": file,
                "layer": "CI/CD :: Cloud IAM / OIDC Federation",
                "issue": "Workflow uses cloud OIDC auth action without `permissions: id-token: write`.",
                "fix": "Add `permissions: { id-token: write, contents: read }` to the workflow or job.",
            }
        )
    if (
        re.search(r"ghcr\.io", content, re.I)
        and re.search(r"docker/build-push-action|docker push", content, re.I)
        and not re.search(r"packages:\s*write", content, re.I)
    ):
        findings.append(
            {
                "file": file,
                "layer": "CI/CD :: Container Registry Auth",
                "issue": "Workflow pushes to ghcr.io without `permissions: packages: write`.",
                "fix": "Add `packages: write` under job `permissions`.",
            }
        )
    if re.search(r"terraform\s+apply|kubectl\s+apply|helm\s+upgrade", content, re.I) and not re.search(r"\bconcurrency:", content, re.I):
        findings.append(
            {
                "file": file,
                "layer": "CI/CD :: Deployment Serialization",
                "issue": "Workflow runs `kubectl apply` / `helm upgrade` / `terraform apply` without a `concurrency:` lock group.",
                "fix": "Add `concurrency: { group: deploy-${{ github.ref }}, cancel-in-progress: false }` to prevent "
                "racing deploys and state lock collisions.",
            }
        )
    return findings
