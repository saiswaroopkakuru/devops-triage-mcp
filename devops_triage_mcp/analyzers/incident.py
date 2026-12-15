"""Cross-stack incident triage: correlates CI/CD -> Docker -> Kubernetes failures to find the upstream root cause."""

from __future__ import annotations

import os
import re
from concurrent.futures import ThreadPoolExecutor

from ..runner import discover_workspace_assets
from .cicd import triage_cicd
from .docker import triage_docker
from .kubernetes import triage_kubernetes

_GENERIC_IDS = {"CICD_UNCLASSIFIED_STEP_ERROR", "DOCKER_BUILD_OR_RUNTIME_ERROR", "K8S_UNCLASSIFIED_ERROR"}
_SEVERITY_SCORE = {"critical": 4, "high": 3, "medium": 2, "info": 0}
_LAYER_ORDER = {"docker": 0.3, "kubernetes": 0.2}


def _is_generic_fallback(report: dict) -> bool:
    what = report["what"]
    return (
        what["failureId"] in _GENERIC_IDS
        and not what.get("staticConfigIssues")
        and not what.get("brokenContainers")
        and not what.get("brokenPods")
    )


def _origin_score(report: dict) -> float:
    """Concrete artifact/workload signature (100) > downstream CI rollout wrapper (50) > generic error (10)."""
    if report["healthy"]:
        return 0
    if _is_generic_fallback(report):
        base = 10
    elif report["what"]["failureId"] == "CICD_KUBE_ROLLOUT_FAILED":
        base = 50
    else:
        base = 100
    # Domain tie-breaker: artifact/runtime layers precede delivery pipeline symptom layers
    return base + _SEVERITY_SCORE.get(report["what"]["severity"], 0) + _LAYER_ORDER.get(report["domain"], 0.1)


def triage_incident(
    cwd: str | None = None, symptom: str = "", logText: str = "", namespace: str = "default", collectLive: bool = True
) -> dict:
    cwd = cwd or os.getcwd()
    combined = f"{symptom}\n{logText}".strip()
    assets = discover_workspace_assets(cwd)

    mentions_cicd = bool(
        re.search(r"\b(github actions|gitlab|jenkins|workflow|pipeline|gh run|npm ci|terraform|oidc|deploy job)\b", combined, re.I)
    ) or bool(assets["cicd"])
    mentions_docker = bool(
        re.search(r"\b(docker|dockerfile|compose|container|buildx|image|entrypoint|137|127|126|exec format error)\b", combined, re.I)
    ) or bool(assets["docker"])
    mentions_k8s = bool(
        re.search(
            r"\b(k8s|kubernetes|kubectl|pod|deployment|crashloop|oomkilled|imagepull|pending|namespace|helm|service|ingress|endpoints)\b",
            combined,
            re.I,
        )
    ) or bool(assets["kubernetes"])

    # Run the relevant domain analyzers in parallel (all three if nothing matched)
    run_all = not (mentions_cicd or mentions_docker or mentions_k8s)
    jobs = []
    if run_all or mentions_cicd:
        jobs.append((triage_cicd, {"cwd": cwd, "logText": combined, "collectLive": collectLive}))
    if run_all or mentions_docker:
        jobs.append((triage_docker, {"cwd": cwd, "logText": combined, "collectLive": collectLive}))
    if run_all or mentions_k8s:
        jobs.append((triage_kubernetes, {"cwd": cwd, "namespace": namespace, "logText": combined, "collectLive": collectLive}))
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        reports = list(pool.map(lambda job: job[0](**job[1]), jobs))

    # Drop generic error echoes in sibling domains when a concrete signature matched somewhere
    concrete_somewhere = any(not r["healthy"] and not _is_generic_fallback(r) for r in reports)
    failing = [r for r in reports if not r["healthy"] and not (concrete_somewhere and _is_generic_fallback(r))]
    primary = sorted(failing or reports, key=_origin_score, reverse=True)[0]

    return {
        "incidentSummary": {
            "healthy": not failing,
            "domainsInspected": [r["domain"] for r in reports],
            "domainsBroken": [r["domain"] for r in failing],
            "primaryOriginDomain": primary["domain"],
            "whereTriageIsHappening": primary["where"],
            "whatFailed": {
                "failureId": primary["what"]["failureId"],
                "severity": primary["what"]["severity"],
                "title": primary["what"]["title"],
                "evidence": primary["what"]["evidence"],
            },
            "causalChain": build_causal_chain(failing, primary),
            "rootCause": primary["rootCause"],
            "immediateFixSteps": primary["remediation"]["immediateSteps"],
            "howToAutomate": primary["automation"],
        },
        "domainBreakdown": reports,
    }


def build_causal_chain(failing: list[dict], primary: dict) -> list[str]:
    if not failing:
        return ["No active failures detected across inspected DevOps layers."]
    if len(failing) == 1:
        return [f"[{primary['domain'].upper()}] {primary['where']['layer']} -> {primary['what']['title']}"]
    by_domain = {r["domain"]: r for r in failing}
    labels = [("docker", "Container/Artifact Layer"), ("kubernetes", "Cluster Workload Layer"), ("cicd", "Pipeline Delivery Layer")]
    chain = []
    for domain, label in labels:
        if domain in by_domain:
            r = by_domain[domain]
            chain.append(f"{len(chain) + 1}. {label} ({r['where']['layer']}): {r['what']['title']}")
    return chain
