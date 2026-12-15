"""Curated read-only triage and rollback commands.

Generated from the original data tables; edit freely.
"""

COMMAND_PLAYBOOK = {
    "cicd": {
        "githubActions": [
            "gh run list --limit 10",
            "gh run view <run-id> --log-failed",
            "gh workflow list",
            "gh pr checks",
        ],
        "gitlabCi": ["glab ci status", "glab ci list", "glab ci trace <job-id>", "glab ci lint"],
        "gitAndTerraform": ["git status", "git log -n 5 --oneline", "terraform validate", "terraform state list"],
    },
    "docker": {
        "diagnostics": [
            "docker version",
            "docker info",
            "docker ps -a",
            "docker inspect <container>",
            "docker logs --tail 150 <container>",
            "docker stats --no-stream",
            "docker events --since 30m --until 0s",
            "docker system df",
            "docker compose ps",
            "docker compose logs --tail 150",
            "docker compose config",
        ],
        "remediation": [
            "docker restart <container>",
            "docker compose up -d --build",
            "docker buildx build --platform linux/amd64 -t <image> .",
        ],
    },
    "kubernetes": {
        "clusterAndNodes": [
            "kubectl config current-context",
            "kubectl cluster-info",
            "kubectl get nodes -o wide",
            "kubectl top nodes",
            "kubectl describe node <node>",
        ],
        "workloadTriage": [
            "kubectl get pods -n <namespace> -o wide",
            "kubectl describe pod <pod> -n <namespace>",
            "kubectl logs <pod> -n <namespace> --tail=150",
            "kubectl logs <pod> -n <namespace> --previous --tail=150",
            "kubectl get events -n <namespace> --sort-by=.lastTimestamp",
            "kubectl get svc,endpoints,ingress,pvc -n <namespace>",
            "kubectl rollout status deployment/<name> -n <namespace>",
            "kubectl rollout history deployment/<name> -n <namespace>",
        ],
        "remediation": [
            "kubectl rollout undo deployment/<name> -n <namespace>",
            "kubectl rollout restart deployment/<name> -n <namespace>",
            "helm history <release> -n <namespace>",
            "helm rollback <release> <revision> -n <namespace>",
        ],
    },
}
