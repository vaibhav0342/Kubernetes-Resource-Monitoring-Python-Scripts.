#!/usr/bin/env python3
"""
********************* VAIBHAV UPARE ********************
k8s_pod_security_check_table.py

Checks pod-level security settings for pods (default label: ALL (environment=prod))
and generates a CSV report + shows console table.

Requirements:

Use a virtual environment (recommended)

 apt install python3.12-venv -y

# Create a venv in your home dir
python3 -m venv ~/k8s-venv

# Activate it
source ~/k8s-venv/bin/activate

# Install needed packages inside venv
pip install kubernetes tabulate -y 

#   Run  
~/k8s-venv/bin/python ~/k8s_pod_security_check_table.py --kubeconfig ~/.kube/config --namespace all --label ""  

"""

import argparse
import csv
import os
from datetime import datetime
from kubernetes import config, client
from kubernetes.client.rest import ApiException
from tabulate import tabulate

# ---- Check helpers ----
def check_pod_security(pod):
    """
    Returns a list of issues for the given V1Pod object.
    Each issue is a dict: { 'target': ns/pod, 'container': <name>, 'issue': <text>, 'severity': <level> }
    """
    issues = []
    meta = pod.metadata
    spec = pod.spec
    pod_id = f"{meta.namespace}/{meta.name}"

    # Host namespaces
    if spec.host_network:
        issues.append({"target": pod_id, "container": "", "issue": "hostNetwork=true", "severity": "High"})
    if spec.host_pid:
        issues.append({"target": pod_id, "container": "", "issue": "hostPID=true", "severity": "High"})
    if spec.host_ipc:
        issues.append({"target": pod_id, "container": "", "issue": "hostIPC=true", "severity": "High"})

    # Pod-level securityContext
    pod_sc = spec.security_context
    if not pod_sc:
        issues.append({"target": pod_id, "container": "", "issue": "Pod securityContext missing", "severity": "Low"})
    else:
        if getattr(pod_sc, "run_as_non_root", None) is not True:
            issues.append({"target": pod_id, "container": "", "issue": "runAsNonRoot not true", "severity": "Medium"})

    # Automount SA token
    if spec.automount_service_account_token:
        issues.append({"target": pod_id, "container": "", "issue": "automountServiceAccountToken=true", "severity": "Medium"})

    # Volumes: hostPath
    for vol in (spec.volumes or []):
        if vol.host_path:
            issues.append({"target": pod_id, "container": "", "issue": f"hostPath volume: {vol.name}", "severity": "High"})

    # Container checks
    containers = (spec.containers or []) + (spec.init_containers or [])
    for c in containers:
        sc = c.security_context
        if sc and getattr(sc, "privileged", False):
            issues.append({"target": pod_id, "container": c.name, "issue": "privileged=true", "severity": "High"})
        if not sc or getattr(sc, "allow_privilege_escalation", None) is not False:
            issues.append({"target": pod_id, "container": c.name, "issue": "allowPrivilegeEscalation not false", "severity": "Medium"})
        if not sc or getattr(sc, "read_only_root_filesystem", None) is not True:
            issues.append({"target": pod_id, "container": c.name, "issue": "readOnlyRootFilesystem not true", "severity": "Medium"})

    if not issues:
        issues.append({"target": pod_id, "container": "", "issue": "Compliant ✅", "severity": "Info"})
    return issues

# ---- Reporting ----
def generate_csv(rows, filename):
    fieldnames = ["target", "container", "issue", "severity"]
    with open(filename, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)

def print_table(rows):
    table = [[r["target"], r["container"], r["issue"], r["severity"]] for r in rows]
    print("\nKubernetes Pod Security Report")
    print("Generated:", datetime.utcnow().strftime("%Y-%m-%d %H:%M:%SZ"))
    print(tabulate(table, headers=["Pod", "Container", "Issue", "Severity"], tablefmt="grid"))

# ---- Main ----
def main():
    ap = argparse.ArgumentParser(description="K8s pod-level security checks")
    ap.add_argument("--kubeconfig", default=None, help="Path to kubeconfig (omit to use in-cluster)")
    ap.add_argument("--namespace", default="all", help="Namespace or 'all'")
    ap.add_argument("--label", default="environment=prod", help="Label selector, e.g. environment=prod")
    ap.add_argument("--csv", default="pod_security_report.csv", help="CSV output file")
    args = ap.parse_args()

    # Load config
    if args.kubeconfig:
        config.load_kube_config(config_file=args.kubeconfig)
    else:
        config.load_incluster_config()

    v1 = client.CoreV1Api()

    try:
        if args.namespace == "all":
            pods = v1.list_pod_for_all_namespaces(label_selector=args.label).items
        else:
            pods = v1.list_namespaced_pod(namespace=args.namespace, label_selector=args.label).items
    except ApiException as e:
        print("Error listing pods:", e)
        return

    rows = []
    for pod in pods:
        rows.extend(check_pod_security(pod))

    # Sort by severity
    severity_order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    rows.sort(key=lambda r: (severity_order.get(r["severity"], 99), r["target"]))

    generate_csv(rows, args.csv)
    print_table(rows)
    print(f"\nCSV report written: {os.path.abspath(args.csv)}")

if __name__ == "__main__":
    main()
