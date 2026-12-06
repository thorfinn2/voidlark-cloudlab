"""Auto-remediation for two classes of exposure.

The function is intentionally small and one-directional: it only removes
public access. It never opens a rule, never reads object bytes, and never
deletes a bucket.

A security group rule is in scope when it allows TCP/22, or every port
(protocol -1 or a range that includes 22), from or to ``0.0.0.0/0`` or
``::/0``. The public CIDR is revoked and any other CIDR on the same rule is
left in place. A separate HTTPS rule is not touched.

An S3 bucket is in scope when its public access block is missing or
incomplete, when its ACL grants AllUsers or AuthenticatedUsers, or when a
bucket policy allows a public principal without a restrictive condition
(source VPC endpoint, source account, organization, or principal ARN).
A deny of non-TLS requests is added when it is missing. Service principals
and denies are preserved.
"""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

LOG = logging.getLogger()
LOG.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$")
SECURITY_GROUP_RE = re.compile(r"^sg-[0-9a-fA-F]{8,64}$")

PUBLIC_ACL_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}
PUBLIC_CIDRS_V4 = {"0.0.0.0/0"}
PUBLIC_CIDRS_V6 = {"::/0"}
RESTRICTIVE_CONDITION_KEYS = {
    "aws:sourcevpce",
    "aws:sourceaccount",
    "aws:principalorgid",
    "aws:principalarn",
    "aws:principalaccount",
    "aws:userid",
}
DESIRED_PUBLIC_ACCESS_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
MISSING_PUBLIC_ACCESS_BLOCK = {
    "NoSuchPublicAccessBlockConfiguration",
    "NoSuchPublicAccessBlock",
}
MISSING_BUCKET_POLICY = {"NoSuchBucketPolicy"}
MISSING_OWNERSHIP = {"OwnershipControlsNotFoundError", "NoSuchOwnershipControls"}
ACL_UNSUPPORTED = {"AccessControlListNotSupported"}


def client(service: str):
    """Build a client. Path-style S3 is required when the endpoint is LocalStack."""
    endpoint = os.environ.get("AWS_ENDPOINT_URL")
    if not endpoint:
        return boto3.client(service)
    if service == "s3":
        return boto3.client(
            "s3",
            endpoint_url=endpoint,
            config=Config(s3={"addressing_style": "path"}),
        )
    return boto3.client(service, endpoint_url=endpoint)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def principal_is_public(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, str):
        return principal == "*"
    if isinstance(principal, list):
        return any(principal_is_public(item) for item in principal)
    if isinstance(principal, dict):
        for key in ("AWS", "CanonicalUser", "*"):
            for item in _as_list(principal.get(key)):
                if item == "*":
                    return True
        return False
    return False


def has_restrictive_condition(statement: dict) -> bool:
    condition = statement.get("Condition")
    if not isinstance(condition, dict):
        return False
    for pairs in condition.values():
        if not isinstance(pairs, dict):
            continue
        for key in pairs:
            leaf = str(key).split("/")[-1].lower()
            if leaf in RESTRICTIVE_CONDITION_KEYS:
                return True
    return False


def action_covers_all_s3(action: Any) -> bool:
    actions = {str(item) for item in _as_list(action)}
    return "*" in actions or "s3:*" in actions


def is_tls_deny(statement: dict) -> bool:
    if statement.get("Effect") != "Deny":
        return False
    if not action_covers_all_s3(statement.get("Action")):
        return False
    condition = statement.get("Condition") or {}
    bools = condition.get("Bool") or condition.get("bool") or {}
    if not isinstance(bools, dict):
        return False
    for key, value in bools.items():
        if str(key).lower() == "aws:securetransport" and str(value).lower() == "false":
            return True
    return False


def tls_deny_statement(bucket: str) -> dict:
    arn = f"arn:aws:s3:::{bucket}"
    return {
        "Sid": "DenyInsecureTransport",
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [arn, f"{arn}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }


def parse_policy(raw: str | None) -> dict | None:
    if not raw:
        return None
    try:
        document = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(document, dict):
        return None
    return document


def remediate_policy_document(document: dict, bucket: str) -> tuple[dict, bool]:
    """Return a policy without public allows, plus whether it changed."""
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        statements = []

    kept: list[dict] = []
    changed = False
    for statement in statements:
        if not isinstance(statement, dict):
            changed = True
            continue
        public_allow = (
            statement.get("Effect") == "Allow"
            and principal_is_public(statement.get("Principal"))
            and not has_restrictive_condition(statement)
        )
        if public_allow:
            changed = True
            continue
        kept.append(statement)

    if not any(is_tls_deny(statement) for statement in kept):
        kept.append(tls_deny_statement(bucket))
        changed = True

    updated = {"Version": document.get("Version") or "2012-10-17", "Statement": kept}
    if "Id" in document:
        updated["Id"] = document["Id"]
    return updated, changed


def targets_from_event(event: dict | None) -> tuple[list[str] | None, list[str] | None]:
    """Return bucket names and security group ids.

    ``None`` means every resource of that type. A list, including an empty
    one, means only those identifiers. An empty invoke (``{}``) scans.
    An event this function does not understand changes nothing.
    """
    event = event or {}
    if not event or event.get("scan") is True:
        return None, None

    detail_type = str(event.get("detail-type") or event.get("detail_type") or "")
    if detail_type == "Scheduled Event":
        return None, None

    detail = event.get("detail") if isinstance(event.get("detail"), dict) else {}
    if detail.get("scan") is True:
        return None, None

    if any(key in event for key in ("bucketName", "bucket", "groupId")):
        buckets = [event["bucketName"]] if event.get("bucketName") else []
        if not buckets and event.get("bucket"):
            buckets = [event["bucket"]]
        groups = [event["groupId"]] if event.get("groupId") else []
        return buckets, groups

    params = detail.get("requestParameters") if isinstance(detail.get("requestParameters"), dict) else {}
    event_source = str(detail.get("eventSource") or event.get("source") or "").lower()
    bucket_name = params.get("bucketName") or params.get("bucket") or detail.get("bucketName")
    group_id = params.get("groupId") or detail.get("groupId")

    if "s3.amazonaws.com" in event_source and bucket_name:
        return [str(bucket_name)], []
    if "ec2.amazonaws.com" in event_source and group_id:
        return [], [str(group_id)]
    if bucket_name or group_id:
        return (
            [str(bucket_name)] if bucket_name else [],
            [str(group_id)] if group_id else [],
        )
    return [], []


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", ""))


def _put_policy(s3, bucket: str, document: dict) -> None:
    body = json.dumps(document)
    try:
        s3.put_bucket_policy(Bucket=bucket, Policy=body)
    except ClientError:
        LOG.info("replacing bucket policy failed; deleting it before retry bucket=%s", bucket)
        s3.delete_bucket_policy(Bucket=bucket)
        s3.put_bucket_policy(Bucket=bucket, Policy=body)


def remediate_policy(s3, bucket: str) -> str:
    raw = None
    try:
        raw = s3.get_bucket_policy(Bucket=bucket)["Policy"]
    except ClientError as exc:
        if _error_code(exc) not in MISSING_BUCKET_POLICY:
            raise
    document = parse_policy(raw)
    if raw and document is None:
        _put_policy(
            s3,
            bucket,
            {"Version": "2012-10-17", "Statement": [tls_deny_statement(bucket)]},
        )
        return "fixed"
    base = document or {"Version": "2012-10-17", "Statement": []}
    updated, changed = remediate_policy_document(base, bucket)
    if not changed:
        return "unchanged"
    _put_policy(s3, bucket, updated)
    return "fixed"


def _ownership_enforced(s3, bucket: str) -> bool:
    try:
        controls = s3.get_bucket_ownership_controls(Bucket=bucket)
    except ClientError as exc:
        if _error_code(exc) in MISSING_OWNERSHIP:
            return False
        raise
    rules = controls.get("OwnershipControls", {}).get("Rules", [])
    return any(rule.get("ObjectOwnership") == "BucketOwnerEnforced" for rule in rules)


def _acl_is_public(s3, bucket: str) -> bool:
    try:
        acl = s3.get_bucket_acl(Bucket=bucket)
    except ClientError as exc:
        if _error_code(exc) in ACL_UNSUPPORTED:
            return False
        raise
    for grant in acl.get("Grants", []):
        uri = str((grant.get("Grantee") or {}).get("URI", ""))
        if uri in PUBLIC_ACL_URIS:
            return True
    return False


def remediate_ownership(s3, bucket: str) -> str:
    if _ownership_enforced(s3, bucket):
        return "unchanged"
    if not _acl_is_public(s3, bucket):
        return "unchanged"
    s3.put_bucket_ownership_controls(
        Bucket=bucket,
        OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
    )
    return "fixed"


def remediate_public_access_block(s3, bucket: str) -> str:
    try:
        configuration = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as exc:
        if _error_code(exc) not in MISSING_PUBLIC_ACCESS_BLOCK:
            raise
        configuration = {}
    if all(configuration.get(key) is True for key in DESIRED_PUBLIC_ACCESS_BLOCK):
        return "unchanged"
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration=DESIRED_PUBLIC_ACCESS_BLOCK,
    )
    return "fixed"


def remediate_bucket(s3, bucket: str) -> dict:
    if not BUCKET_RE.fullmatch(bucket):
        raise ValueError(f"invalid bucket name: {bucket}")
    policy_status = remediate_policy(s3, bucket)
    ownership_status = remediate_ownership(s3, bucket)
    block_status = remediate_public_access_block(s3, bucket)
    LOG.info(
        "bucket=%s policy=%s ownership=%s public_access_block=%s",
        bucket,
        policy_status,
        ownership_status,
        block_status,
    )
    return {
        "bucket": bucket,
        "policy": policy_status,
        "ownership": ownership_status,
        "public_access_block": block_status,
    }


def rule_exposes_ssh(permission: dict) -> bool:
    protocol = str(permission.get("IpProtocol", "")).lower()
    if protocol not in {"tcp", "6", "-1"}:
        return False
    if protocol in {"tcp", "6"}:
        from_port = permission.get("FromPort")
        to_port = permission.get("ToPort")
        if from_port is None or to_port is None:
            return False
        if not (int(from_port) <= 22 <= int(to_port)):
            return False
    v4 = [item for item in permission.get("IpRanges", []) if item.get("CidrIp") in PUBLIC_CIDRS_V4]
    v6 = [item for item in permission.get("Ipv6Ranges", []) if item.get("CidrIpv6") in PUBLIC_CIDRS_V6]
    return bool(v4 or v6)


def _revoke_permission(ec2, group_id: str, permission: dict, *, egress: bool) -> int:
    protocol = str(permission.get("IpProtocol"))
    base: dict[str, Any] = {"IpProtocol": protocol}
    if protocol not in {"-1", "all"}:
        base["FromPort"] = permission["FromPort"]
        base["ToPort"] = permission["ToPort"]
    revoked = 0
    api = ec2.revoke_security_group_egress if egress else ec2.revoke_security_group_ingress
    if any(item.get("CidrIp") in PUBLIC_CIDRS_V4 for item in permission.get("IpRanges", [])):
        api(GroupId=group_id, IpPermissions=[{**base, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        revoked += 1
    if any(item.get("CidrIpv6") in PUBLIC_CIDRS_V6 for item in permission.get("Ipv6Ranges", [])):
        api(GroupId=group_id, IpPermissions=[{**base, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}])
        revoked += 1
    return revoked


def remediate_security_group(ec2, group_id: str) -> dict:
    if not SECURITY_GROUP_RE.fullmatch(group_id):
        raise ValueError(f"invalid security group id: {group_id}")
    described = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    revoked_ingress = 0
    revoked_egress = 0
    for permission in described.get("IpPermissions", []):
        if rule_exposes_ssh(permission):
            revoked_ingress += _revoke_permission(ec2, group_id, permission, egress=False)
    for permission in described.get("IpPermissionsEgress", []):
        if rule_exposes_ssh(permission):
            revoked_egress += _revoke_permission(ec2, group_id, permission, egress=True)
    LOG.info(
        "security_group=%s revoked_ingress=%s revoked_egress=%s",
        group_id,
        revoked_ingress,
        revoked_egress,
    )
    return {
        "group_id": group_id,
        "revoked_ingress": revoked_ingress,
        "revoked_egress": revoked_egress,
    }


def _bucket_names(s3, selected: list[str] | None) -> list[str]:
    if selected is not None:
        return selected
    return [bucket["Name"] for bucket in s3.list_buckets().get("Buckets", [])]


def _security_group_ids(ec2, selected: list[str] | None) -> list[str]:
    if selected is not None:
        return selected
    identifiers: list[str] = []
    paginator = ec2.get_paginator("describe_security_groups")
    for page in paginator.paginate():
        identifiers.extend(group["GroupId"] for group in page.get("SecurityGroups", []))
    return identifiers


def handler(event, context):
    """Lambda entry point. ``context`` is unused; AWS still passes it."""
    del context
    buckets, groups = targets_from_event(event if isinstance(event, dict) else {})
    s3 = client("s3")
    ec2 = client("ec2")
    report: dict[str, list] = {"buckets": [], "security_groups": [], "errors": []}

    try:
        bucket_names = _bucket_names(s3, buckets)
    except ClientError as exc:
        report["errors"].append({"resource": "*", "message": f"list buckets: {_error_code(exc)}"})
        bucket_names = []

    for name in bucket_names:
        try:
            report["buckets"].append(remediate_bucket(s3, str(name)))
        except Exception as exc:  # one bucket must not abort the scan
            LOG.exception("bucket remediation failed bucket=%s", name)
            report["errors"].append({"resource": str(name), "message": str(exc)})

    try:
        group_ids = _security_group_ids(ec2, groups)
    except ClientError as exc:
        report["errors"].append({"resource": "*", "message": f"list security groups: {_error_code(exc)}"})
        group_ids = []

    for group_id in group_ids:
        try:
            outcome = remediate_security_group(ec2, str(group_id))
            if groups is not None or outcome["revoked_ingress"] or outcome["revoked_egress"]:
                report["security_groups"].append(outcome)
        except Exception as exc:
            LOG.exception("security group remediation failed group_id=%s", group_id)
            report["errors"].append({"resource": str(group_id), "message": str(exc)})

    return report
