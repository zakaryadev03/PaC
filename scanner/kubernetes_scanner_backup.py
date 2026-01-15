import yaml

def rule_missing_limits(container):
    name = container.get("name", "<unknown>")
    resources = container.get("resources", {})
    limits = resources.get("limits")

    if not limits:
        print(f"[WARN] Container '{name}' has NO CPU/Memory limits.")
        return {
            "container": name,
            "rule": "missing_limits",
            "severity": "HIGH",
            "status": "FAIL",
            "message": "Container has no CPU/Memory limits"
        }
    else:
        print(f"[OK] Container '{name}' defines resource limits.")
        return {
            "container": name,
            "rule": "missing_limits",
            "severity": "HIGH",
            "status": "PASS",
            "message": "Container has CPU/Memory limits defined"
        }

def rule_run_as_non_root(container):
    name = container.get("name", "<unknown>")
    security = container.get("securityContext", {})
    run_as_non_root = security.get("runAsNonRoot")

    if run_as_non_root is not True:
        print(f"[WARN] Container '{name}' is running as root or runAsNonRoot not set.")
        return {
            "container": name,
            "rule": "run_as_non_root",
            "severity": "MEDIUM",
            "status": "FAIL",
            "message": "Container is running as root or runAsNonRoot not set"
        }
    else:
        print(f"[OK] Container '{name}' is configured to run as non-root.")
        return {
            "container": name,
            "rule": "run_as_non_root",
            "severity": "MEDIUM",
            "status": "PASS",
            "message": "Container is configured to run as non-root"
        }


def load_kubernetes_config(path):
    RULES = [
    rule_missing_limits,
    rule_run_as_non_root
    ]

    result = []
    """Load and parse a Kubernetes YAML configuration file."""
    with open(path, "r") as f:
        docs = list(yaml.safe_load_all(f))

    for doc in docs:
        if not doc:
            continue
        
        # Extract the list of containers from the configuration
        containers = doc.get('spec', {}).get('containers', [])
    
        for c in containers:
            for rule in RULES:
                rule_result = rule(c)
                result.append(rule_result)
    return result