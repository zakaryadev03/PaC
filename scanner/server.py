# server.py
from fastapi import FastAPI, UploadFile, File
from pydantic import BaseModel
from typing import List, Any, Dict
import uvicorn
from fastapi.middleware.cors import CORSMiddleware

# --- Paste or import your scanner implementation here ---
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
# --- end scanner code ---

# --- assistant generation (very small & local) ---
def snippet_resources_example():
    return (
        "resources:\n"
        "  requests:\n"
        "    cpu: \"100m\"\n"
        "    memory: \"128Mi\"\n"
        "  limits:\n"
        "    cpu: \"500m\"\n"
        "    memory: \"256Mi\"\n"
    )

def snippet_security_example():
    return (
        "securityContext:\n"
        "  runAsNonRoot: true\n"
        "  runAsUser: 1000  # non-zero UID\n"
    )

def generate_suggestions(manifest_text: str, scan_results: List[Dict[str, Any]]) -> str:
    # Build a compact assistant response from the scan results + manifest content
    lines = []
    lines.append("KubeGuard assistant — quick suggestions\n")

    # Summary counts
    total = len(scan_results)
    fails = [r for r in scan_results if r["status"] == "FAIL"]
    lines.append(f"Scanned {total} container-checks. {len(fails)} FAIL(s).\n")

    # Per-failure actionable tips
    seen_rules = set()
    for r in fails:
        rule = r["rule"]
        if rule in seen_rules:
            continue
        seen_rules.add(rule)

        if rule == "missing_limits":
            lines.append("Missing resource limits:")
            lines.append("- Why: Without limits a container can consume all node CPU/memory and cause instability.")
            lines.append("- Fix: Add both `resources.limits` and `resources.requests` for containers. Example:")
            lines.append("```yaml\n" + snippet_resources_example() + "```")
            lines.append("")
        elif rule == "missing_requests":
            lines.append("Missing resource requests:")
            lines.append("- Why: Requests determine scheduler decisions and stability under load.")
            lines.append("- Fix: Add `resources.requests` matching expected baseline usage. Example:")
            lines.append("```yaml\n" + snippet_resources_example() + "```")
            lines.append("")
        elif rule == "run_as_non_root":
            lines.append("Container not configured to run as non-root:")
            lines.append("- Why: Running as root increases blast radius if an attacker escapes container boundaries.")
            lines.append("- Fix: Set `securityContext.runAsNonRoot: true` and set a non-zero `runAsUser` if needed. Example:")
            lines.append("```yaml\n" + snippet_security_example() + "```")
            lines.append("")
        else:
            lines.append(f"{rule}: investigate.")

    # If no fails, offer positive reinforcement + extra best practices
    if not fails:
        lines.append("All scanned checks passed — nice! A few extra best-practices you might still consider:")
    else:
        lines.append("Additional best-practices you may want to consider:")

    lines.extend([
        "- Add liveness and readiness probes for critical containers.",
        "- Prefer immutable container images (use digests) and set imagePullPolicy appropriately.",
        "- Limit Linux capabilities and avoid privileged containers.",
        "- Consider enforcing cluster-level policies (Pod Security Admission / OPA Gatekeeper) for consistency.",
        "",
        "If you'd like, I can produce a full suggested fix for any single resource (e.g. a Deployment) — tell me which resource name and I’ll produce a patch snippet."
    ])

    return "\n".join(lines)

# --- FastAPI app ---
app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class TextScanRequest(BaseModel):
    manifest: str

@app.post("/scan/text")
async def scan_text(payload: TextScanRequest):
    manifest = payload.manifest
    results = load_kubernetes_manifest_from_text(manifest)
    assistant = generate_suggestions(manifest, results)
    return {"results": results, "assistant": assistant}

@app.post("/scan/file")
async def scan_file(file: UploadFile = File(...)):
    contents = await file.read()
    manifest = contents.decode("utf-8")
    results = load_kubernetes_manifest_from_text(manifest)
    assistant = generate_suggestions(manifest, results)
    return {"results": results, "assistant": assistant}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
