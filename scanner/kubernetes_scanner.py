import yaml

def rule_missing_limits(container):
    name = container.get("name", "<unknown>")
    resources = container.get("resources", {})
    limits = resources.get("limits")
    requests = resources.get("requests")

    if not limits:
        return {
            "container": name,
            "rule": "missing_limits",
            "severity": "HIGH",
            "status": "FAIL",
            "message": "Container has no CPU/Memory limits"
        }
    
    if not requests:
        return {
            "container": name,
            "rule": "missing_requests",
            "severity": "MEDIUM",
            "status": "FAIL",
            "message": "Container has limits but no resource requests"
        }

    return {
        "container": name,
        "rule": "missing_limits",
        "severity": "HIGH",
        "status": "PASS",
        "message": "Container defines CPU/Memory limits and requests"
    }


def rule_run_as_non_root(container):
    name = container.get("name", "<unknown>")
    security = container.get("securityContext", {})
    run_as_non_root = security.get("runAsNonRoot")

    if run_as_non_root is not True:
        return {
            "container": name,
            "rule": "run_as_non_root",
            "severity": "MEDIUM",
            "status": "FAIL",
            "message": "Container is running as root or runAsNonRoot not set"
        }

    return {
        "container": name,
        "rule": "run_as_non_root",
        "severity": "MEDIUM",
        "status": "PASS",
        "message": "Container is configured to run as non-root"
    }


RULES = [
    rule_missing_limits,
    rule_run_as_non_root
]


def extract_containers(doc):
    """Extract containers and initContainers from any Kubernetes workload"""
    spec = doc.get("spec", {})

    # Handle Deployment / ReplicaSet / StatefulSet / DaemonSet
    if "template" in spec:
        spec = spec["template"].get("spec", {})

    containers = spec.get("containers", [])
    init_containers = spec.get("initContainers", [])

    return containers + init_containers


def load_kubernetes_manifest_from_text(yaml_text: str):
    results = []
    docs = list(yaml.safe_load_all(yaml_text))

    for doc in docs:
        if not doc:
            continue

        kind = doc.get("kind", "Unknown")
        name = doc.get("metadata", {}).get("name", "<unnamed>")

        containers = extract_containers(doc)

        for c in containers:
            for rule in RULES:
                r = rule(c)
                r["resource_kind"] = kind
                r["resource_name"] = name
                results.append(r)

    return results
