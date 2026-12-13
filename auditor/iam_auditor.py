from __future__ import annotations

import json
import os
from datetime import datetime, timezone, timedelta
from typing import Any
from urllib.parse import unquote

import boto3
from botocore.exceptions import BotoCoreError, ClientError


def _decode_policy(doc: Any) -> dict:
    """Normalize IAM policy documents returned by boto3."""
    if isinstance(doc, str):
        try:
            doc = json.loads(unquote(doc))
        except json.JSONDecodeError:
            return {}
    return doc if isinstance(doc, dict) else {}


def _statements(policy_doc: dict) -> list[dict]:
    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    return [s for s in statements if isinstance(s, dict)]


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _finding(severity: str, category: str, resource: str, title: str,
             evidence: str, recommendation: str) -> dict:
    return {
        "severity": severity,
        "category": category,
        "resource": resource,
        "title": title,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def analyze_policy(policy_doc: dict, resource: str, source: str) -> list[dict]:
    findings = []
    for stmt in _statements(policy_doc):
        if stmt.get("Effect") != "Allow":
            continue
        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))
        if "*" in actions or any(isinstance(a, str) and a.endswith(":*") for a in actions):
            findings.append(_finding(
                "HIGH", "IAM_POLICY", resource,
                "Wildcard action permission",
                f"{source}: Allow Action contains {actions}",
                "Replace wildcard actions with the minimum required API actions."
            ))
        if "*" in resources:
            findings.append(_finding(
                "HIGH", "IAM_POLICY", resource,
                "Wildcard resource permission",
                f"{source}: Allow Resource contains '*'",
                "Scope the statement to specific resource ARNs where supported."
            ))
        if any(a == "*" for a in actions) and "*" in resources:
            findings.append(_finding(
                "CRITICAL", "IAM_POLICY", resource,
                "Potential administrator-level permission",
                f"{source}: Allow Action='*' and Resource='*'",
                "Remove broad permissions and create a task-specific least-privilege policy."
            ))
    return findings


def analyze_trust_policy(trust_doc: dict, role_name: str) -> list[dict]:
    findings = []
    for stmt in _statements(trust_doc):
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal", {})
        if principal == "*":
            findings.append(_finding(
                "CRITICAL", "ROLE_TRUST", role_name,
                "Wildcard role trust principal",
                "Trust policy allows Principal='*'.",
                "Restrict trusted principals and add appropriate conditions such as "
                "aws:PrincipalOrgID or ExternalId where applicable."
            ))
            continue
        if isinstance(principal, dict):
            for principal_type, values in principal.items():
                for value in _as_list(values):
                    if value == "*":
                        findings.append(_finding(
                            "CRITICAL", "ROLE_TRUST", role_name,
                            "Wildcard role trust principal",
                            f"Trust policy {principal_type} contains '*'.",
                            "Restrict the trusted account, role, service or federated identity."
                        ))
    return findings


class IAMAuditor:
    """Read-only inventory and rule-based IAM auditor."""

    def __init__(self, profile: str | None = None, region: str = "us-east-1"):
        session = boto3.Session(profile_name=profile, region_name=region)
        self.iam = session.client("iam")

    def collect(self) -> dict:
        paginator = self.iam.get_paginator(
            "get_account_authorization_details"
        )

        inventory = {
            "users": [],
            "groups": [],
            "roles": [],
            "policies": [],
        }

        for page in paginator.paginate(
            Filter=[
                "User",
                "Group",
                "Role",
                "LocalManagedPolicy",
                "AWSManagedPolicy",
            ]
        ):
            inventory["users"].extend(
                page.get("UserDetailList", [])
            )

            inventory["groups"].extend(
                page.get("GroupDetailList", [])
            )

            inventory["roles"].extend(
                page.get("RoleDetailList", [])
            )

            inventory["policies"].extend(
                page.get("Policies", [])
            )

        return inventory

    def run(self) -> dict:
        inventory = self.collect()
        findings: list[dict] = []
        policy_by_arn = {
            p.get("Arn"): p for p in inventory["policies"] if p.get("Arn")
        }

        for user in inventory["users"]:
            name = user.get("UserName", "unknown")
            if not user.get("MFADevices"):
                findings.append(_finding(
                    "MEDIUM", "MFA", name, "IAM user has no registered MFA device",
                    "UserDetailList entry contains no MFADevices.",
                    "Enable MFA for this human IAM user; prefer federation and temporary credentials."
                ))

            for policy in user.get("UserPolicyList", []):
                findings.extend(analyze_policy(
                    _decode_policy(policy.get("PolicyDocument")),
                    name, f"inline policy {policy.get('PolicyName', 'unnamed')}"
                ))

            for attached in user.get("AttachedManagedPolicies", []):
                p = policy_by_arn.get(attached.get("PolicyArn"), {})
                doc = p.get("PolicyVersionList", [])
                default = next((v for v in doc if v.get("IsDefaultVersion")), None)
                if default:
                    findings.extend(analyze_policy(
                        _decode_policy(default.get("Document")), name,
                        f"managed policy {attached.get('PolicyName', 'unnamed')}"
                    ))

            # Access-key metadata only; never retrieve secret access keys.
            try:
                keys = self.iam.list_access_keys(UserName=name).get("AccessKeyMetadata", [])
                for key in keys:
                    if key.get("Status") != "Active":
                        continue
                    last_used = self.iam.get_access_key_last_used(
                        AccessKeyId=key["AccessKeyId"]
                    ).get("AccessKeyLastUsed", {})
                    last_date = last_used.get("LastUsedDate")
                    if not last_date:
                        findings.append(_finding(
                            "MEDIUM", "ACCESS_KEY", name,
                            "Active access key has no recorded last use",
                            f"Access key {key['AccessKeyId'][-4:]} has no LastUsedDate.",
                            "Confirm whether the key is needed; rotate or deactivate unused keys "
                            "through an approved change process."
                        ))
            except (ClientError, BotoCoreError) as exc:
                findings.append(_finding(
                    "LOW", "AUDIT_COVERAGE", name, "Could not inspect access-key metadata",
                    str(exc), "Grant the audit role read-only access to IAM access-key metadata."
                ))
        for group in inventory["groups"]:
            name = group.get("GroupName", "unknown")

            for policy in group.get("GroupPolicyList", []):
                findings.extend(
                    analyze_policy(
                        _decode_policy(policy.get("PolicyDocument")),
                        name,
                        f"inline group policy "
                        f"{policy.get('PolicyName', 'unnamed')}"
                    )
                )

            for attached in group.get("AttachedManagedPolicies", []):
                policy_data = policy_by_arn.get(
                    attached.get("PolicyArn"), {}
                )

                versions = policy_data.get(
                    "PolicyVersionList", []
                )

                default = next(
                    (
                        version for version in versions
                        if version.get("IsDefaultVersion")
                    ),
                    None
                )

                if default:
                    findings.extend(
                        analyze_policy(
                            _decode_policy(default.get("Document")),
                            name,
                            f"managed group policy "
                            f"{attached.get('PolicyName', 'unnamed')}"
                        )
                    )

        for role in inventory["roles"]:
            name = role.get("RoleName", "unknown")
            findings.extend(analyze_trust_policy(
                _decode_policy(role.get("AssumeRolePolicyDocument")), name
            ))
            for policy in role.get("RolePolicyList", []):
                findings.extend(analyze_policy(
                    _decode_policy(policy.get("PolicyDocument")),
                    name, f"inline role policy {policy.get('PolicyName', 'unnamed')}"
                ))
            for attached in role.get("AttachedManagedPolicies", []):
                p = policy_by_arn.get(attached.get("PolicyArn"), {})
                versions = p.get("PolicyVersionList", [])
                default = next((v for v in versions if v.get("IsDefaultVersion")), None)
                if default:
                    findings.extend(analyze_policy(
                        _decode_policy(default.get("Document")),
                        name, f"managed role policy {attached.get('PolicyName', 'unnamed')}"
                    ))

        counts = {
            level: sum(1 for f in findings if f["severity"] == level)
            for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        }
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "account_id": self.iam.get_account_summary()["SummaryMap"].get("Account", "unknown"),
            "inventory": {
                "users": len(inventory["users"]),
                "groups": len(inventory["groups"]),
                "roles": len(inventory["roles"]),
                "managed_policies": len(inventory["policies"]),
            },
            "finding_counts": counts,
            "findings": findings,
            "limitations": [
                "This is a rule-based snapshot, not a complete AWS security assessment.",
                "Wildcard detection is heuristic and does not prove exploitability.",
                "It does not evaluate every condition, resource policy, SCP, permission boundary, "
                "session policy, external identity provider or effective permission path.",
                "No AWS resources are modified."
            ],
        }


def write_reports(result: dict, out_dir: str = "reports") -> tuple[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    json_path = os.path.join(out_dir, f"iam-audit-{stamp}.json")
    md_path = os.path.join(out_dir, f"iam-audit-{stamp}.md")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, default=str)
    lines = [
        "# AWS IAM Security Audit",
        "",
        f"- Generated: {result['generated_at']}",
        f"- Account ID: {result['account_id']}",
        f"- Inventory: {result['inventory']}",
        f"- Findings: {result['finding_counts']}",
        "",
        "## Findings",
        ""
    ]
    for item in result["findings"]:
        lines += [
            f"### [{item['severity']}] {item['title']}",
            f"- Category: {item['category']}",
            f"- Resource: {item['resource']}",
            f"- Evidence: {item['evidence']}",
            f"- Recommendation: {item['recommendation']}",
            ""
        ]
    lines += ["## Limitations", ""] + [f"- {x}" for x in result["limitations"]]
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return json_path, md_path
