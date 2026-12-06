from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class RunbookCategory(str, Enum):
    WEB_APP = "web-app"
    LINUX = "linux"
    WINDOWS = "windows"
    ACTIVE_DIRECTORY = "active-directory"
    CLOUD = "cloud"
    DATABASE = "database"
    NETWORK_DEVICE = "network-device"
    KUBERNETES = "kubernetes"


@dataclass(frozen=True)
class Runbook:
    name: str
    category: RunbookCategory
    summary: str
    authorization_checks: list[str]
    prerequisites: list[str]
    safe_access_steps: list[str]
    evidence_to_capture: list[str]
    safety_notes: list[str]
    common_tools: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        return data


class RunbookRegistry:
    def __init__(self, runbooks: list[Runbook] | None = None) -> None:
        self._runbooks = {runbook.name: runbook for runbook in runbooks or default_runbooks()}

    def list(self, category: RunbookCategory | None = None) -> list[Runbook]:
        runbooks = sorted(self._runbooks.values(), key=lambda item: (item.category.value, item.name))
        if category is None:
            return runbooks
        return [runbook for runbook in runbooks if runbook.category is category]

    def get(self, name: str) -> Runbook:
        try:
            return self._runbooks[name]
        except KeyError as exc:
            available = ", ".join(sorted(self._runbooks))
            raise KeyError(f"Unknown runbook '{name}'. Available runbooks: {available}") from exc


def default_runbooks() -> list[Runbook]:
    return [
        Runbook(
            name="web-application",
            category=RunbookCategory.WEB_APP,
            summary="Safely access an authorized web application for assessment and evidence capture.",
            authorization_checks=[
                "Confirm the exact URL, hostnames, and environments are in scope.",
                "Confirm whether authentication testing, forms, uploads, and destructive workflows are allowed.",
                "Confirm test accounts, roles, and rate limits.",
            ],
            prerequisites=[
                "Browser profile dedicated to the engagement.",
                "Proxy configuration if manual traffic capture is authorized.",
                "Test credentials and MFA process, if applicable.",
            ],
            safe_access_steps=[
                "Open the application using the dedicated browser profile.",
                "Record landing page, authenticated role, and session context.",
                "Browse read-only areas first and map major workflows.",
                "Use test data only when interacting with forms.",
                "Save relevant requests, responses, screenshots, and notes as evidence.",
            ],
            evidence_to_capture=[
                "URL, timestamp, authenticated role, and environment.",
                "Screenshots of observed behavior.",
                "HTTP request and response pairs where relevant.",
                "Application version or visible build metadata when available.",
            ],
            safety_notes=[
                "Do not submit destructive actions unless the ROE explicitly allows them.",
                "Avoid production data changes unless a named workflow and rollback plan are approved.",
            ],
            common_tools=["burp-suite", "nuclei", "ffuf"],
        ),
        Runbook(
            name="linux-host",
            category=RunbookCategory.LINUX,
            summary="Access an authorized Linux host using provided credentials or approved bastion paths.",
            authorization_checks=[
                "Confirm hostname/IP, user account, access window, and allowed commands.",
                "Confirm whether privilege escalation validation is allowed.",
                "Confirm logging, monitoring, and change-control expectations.",
            ],
            prerequisites=[
                "Approved SSH key or password delivery path.",
                "Bastion/VPN access if required.",
                "Known escalation and change restrictions.",
            ],
            safe_access_steps=[
                "Connect through the approved path using the assigned account.",
                "Record hostname, user, time, and source system.",
                "Run read-only identity and environment checks first.",
                "Inspect configuration only within the approved scope.",
                "Log observations and avoid changing system state unless explicitly approved.",
            ],
            evidence_to_capture=[
                "Connection path and authenticated user.",
                "Host identity and OS/version information.",
                "Relevant file paths, permissions, and configuration excerpts.",
                "Command output for read-only checks.",
            ],
            safety_notes=[
                "Do not modify startup services, users, keys, firewall rules, or scheduled tasks without written approval.",
                "Do not collect secrets; record the existence and location of exposure without copying sensitive values.",
            ],
            common_tools=["ssh", "scp"],
        ),
        Runbook(
            name="windows-host",
            category=RunbookCategory.WINDOWS,
            summary="Access an authorized Windows host using assigned credentials or approved remote management.",
            authorization_checks=[
                "Confirm host, account, remote access method, and allowed administrative actions.",
                "Confirm whether PowerShell, RDP, WinRM, or EDR-triggering tests are allowed.",
                "Confirm evidence-handling rules for event logs and screenshots.",
            ],
            prerequisites=[
                "Approved account and MFA flow.",
                "VPN/bastion access if required.",
                "Remote management method approved by the ROE.",
            ],
            safe_access_steps=[
                "Connect using the approved access method.",
                "Record hostname, user context, domain/workgroup, and access method.",
                "Perform read-only inventory and configuration review first.",
                "Capture relevant screenshots or command output.",
                "Disconnect cleanly and record session end time.",
            ],
            evidence_to_capture=[
                "Host identity, user context, and access method.",
                "Relevant configuration, event, or policy observations.",
                "Screenshots for UI-observed issues.",
            ],
            safety_notes=[
                "Do not dump credentials, tokens, browser secrets, or memory.",
                "Do not create users, services, scheduled tasks, firewall rules, or persistence artifacts.",
            ],
            common_tools=["rdp", "winrm", "powershell"],
        ),
        Runbook(
            name="active-directory",
            category=RunbookCategory.ACTIVE_DIRECTORY,
            summary="Access an authorized AD environment for directory and relationship review.",
            authorization_checks=[
                "Confirm domain, forests, OUs, accounts, and collection methods in scope.",
                "Confirm whether authenticated enumeration is allowed and at what rate.",
                "Confirm restrictions on sensitive groups, privileged accounts, and production DCs.",
            ],
            prerequisites=[
                "Approved domain account.",
                "Approved collection tool and output storage location.",
                "Data classification handling plan for directory relationship data.",
            ],
            safe_access_steps=[
                "Start unauthenticated: ad-dns-srv names the domain controllers, ad-ldap-rootdse reads each one's naming contexts and functional levels, ad-smb-posture checks SMB signing and dialects (or run `ad-recon` to chain the three).",
                "Authenticate with the approved account from the approved workstation or jump host.",
                "Record domain, user, source host, and collection scope.",
                "Prefer read-only directory queries and approved collectors.",
                "Store collection output in the engagement evidence store.",
                "Map observations to findings only after analyst review.",
            ],
            evidence_to_capture=[
                "Collection scope, timestamps, and tool versions.",
                "Relevant group membership or ACL paths.",
                "Screenshots or exported graph evidence for validated paths.",
            ],
            safety_notes=[
                "Do not perform credential dumping, coercion, relay, password spraying, or persistence.",
                "Treat directory exports as sensitive and restrict distribution.",
            ],
            common_tools=["ad-dns-srv", "ad-ldap-rootdse", "ad-smb-posture", "bloodhound"],
        ),
        Runbook(
            name="cloud-account",
            category=RunbookCategory.CLOUD,
            summary="Access an authorized cloud tenant or account using approved read-only credentials.",
            authorization_checks=[
                "Confirm cloud provider, account/subscription/project IDs, regions, and services in scope.",
                "Confirm whether credentials are read-only or whether controlled validation changes are allowed.",
                "Confirm data residency and secret-handling requirements.",
            ],
            prerequisites=[
                "Approved role or federated access.",
                "CLI profile or browser session dedicated to the engagement.",
                "Evidence storage location for exported JSON/configuration.",
            ],
            safe_access_steps=[
                "Authenticate through the approved identity path.",
                "Record account identity and role context.",
                "Perform inventory and configuration review with read-only calls.",
                "Export relevant findings to evidence without storing secrets.",
                "Confirm any proposed remediation or validation change before action.",
            ],
            evidence_to_capture=[
                "Account identity, role, and timestamp.",
                "Resource inventory relevant to the objective.",
                "Policy, exposure, and logging configuration excerpts.",
            ],
            safety_notes=[
                "Prefer read-only roles.",
                "Do not rotate keys, change policies, delete resources, or access customer data unless explicitly authorized.",
            ],
            common_tools=["aws-cli"],
        ),
        Runbook(
            name="database",
            category=RunbookCategory.DATABASE,
            summary="Access an authorized database for configuration and permissions review.",
            authorization_checks=[
                "Confirm database host, instance, schema, account, and allowed query types.",
                "Confirm whether data sampling is allowed and what data classes are prohibited.",
                "Confirm performance constraints and query timeout expectations.",
            ],
            prerequisites=[
                "Approved database account, ideally read-only.",
                "Network path and client tool.",
                "Data handling rules for query output.",
            ],
            safe_access_steps=[
                "Connect with the approved account and record database identity.",
                "Run metadata and permission queries first.",
                "Avoid broad table scans and sensitive data reads.",
                "Capture schema, grants, and configuration observations.",
                "Store only the minimum evidence needed to support findings.",
            ],
            evidence_to_capture=[
                "Database type/version and authenticated role.",
                "Permission grants and risky configuration excerpts.",
                "Query text and bounded output for reviewed checks.",
            ],
            safety_notes=[
                "Do not dump tables or collect sensitive records.",
                "Avoid write queries unless explicitly authorized and reversible.",
            ],
            common_tools=["psql", "sqlcmd", "mysql"],
        ),
        Runbook(
            name="network-device",
            category=RunbookCategory.NETWORK_DEVICE,
            summary="Access an authorized firewall, router, switch, or appliance for configuration review.",
            authorization_checks=[
                "Confirm device identity, management interface, account, and read/write restrictions.",
                "Confirm whether configuration export is allowed.",
                "Confirm change freeze windows and break-glass contacts.",
            ],
            prerequisites=[
                "Approved management network path.",
                "Read-only administrative account when available.",
                "Secure storage for exported configurations.",
            ],
            safe_access_steps=[
                "Connect through the approved management path.",
                "Record device identity, role, firmware/version, and account context.",
                "Review running configuration in read-only mode.",
                "Capture only relevant excerpts when possible.",
                "Do not enter configuration mode unless explicitly authorized.",
            ],
            evidence_to_capture=[
                "Device identity, version, and management path.",
                "Relevant ACL, routing, VPN, logging, or admin-access configuration.",
                "Screenshots or exported snippets for validated issues.",
            ],
            safety_notes=[
                "Do not change interface, routing, firewall, VPN, or admin settings without explicit approval.",
                "Treat full configuration exports as highly sensitive.",
            ],
            common_tools=["ssh", "vendor-management-ui"],
        ),
        Runbook(
            name="kubernetes-cluster",
            category=RunbookCategory.KUBERNETES,
            summary="Access an authorized Kubernetes cluster for posture and workload review.",
            authorization_checks=[
                "Confirm cluster name/context, namespaces, and allowed verbs.",
                "Confirm whether pod exec, logs, and secret metadata review are allowed.",
                "Confirm boundaries around production workloads and service accounts.",
            ],
            prerequisites=[
                "Approved kubeconfig or federated identity.",
                "Namespace and role restrictions.",
                "Evidence handling plan for manifests and logs.",
            ],
            safe_access_steps=[
                "Select the approved context and namespace.",
                "Record cluster, namespace, user, and role context.",
                "Review RBAC, workloads, network policies, and exposed services using read-only commands.",
                "Avoid pod exec and log access unless explicitly approved.",
                "Save relevant manifests or summarized findings as evidence.",
            ],
            evidence_to_capture=[
                "Cluster context, namespace, and authenticated identity.",
                "RBAC, workload, service, ingress, and policy observations.",
                "Relevant manifest excerpts.",
            ],
            safety_notes=[
                "Do not read Kubernetes secrets or exec into pods unless explicitly authorized.",
                "Do not apply, patch, scale, delete, or restart workloads.",
            ],
            common_tools=["kubectl"],
        ),
    ]
