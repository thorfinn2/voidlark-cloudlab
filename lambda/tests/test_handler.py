"""Unit tests for the remediator. AWS calls are mocked with moto."""

from __future__ import annotations

import json
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

import handler

REGION = "eu-west-3"
EVENTS = Path(__file__).resolve().parents[1] / "events"


@pytest.fixture
def aws():
    with mock_aws():
        yield


def _s3():
    return boto3.client("s3", region_name=REGION)


def _ec2():
    return boto3.client("ec2", region_name=REGION)


def _bucket(name: str = "victim-data") -> str:
    _s3().create_bucket(
        Bucket=name,
        CreateBucketConfiguration={"LocationConstraint": REGION},
    )
    return name


def _security_group() -> tuple[str, str]:
    ec2 = _ec2()
    vpc_id = ec2.create_vpc(CidrBlock="10.42.0.0/16")["Vpc"]["VpcId"]
    group_id = ec2.create_security_group(
        GroupName="victim",
        Description="victim",
        VpcId=vpc_id,
    )["GroupId"]
    return vpc_id, group_id


def _ingress(group_id: str, permission: dict) -> None:
    _ec2().authorize_security_group_ingress(GroupId=group_id, IpPermissions=[permission])


def _permissions(group_id: str) -> dict:
    return _ec2().describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]


def _policy(bucket: str) -> dict:
    raw = _s3().get_bucket_policy(Bucket=bucket)["Policy"]
    return json.loads(raw)


def test_targets_empty_event_scans():
    assert handler.targets_from_event({}) == (None, None)
    assert handler.targets_from_event(None) == (None, None)


def test_targets_unknown_event_changes_nothing():
    assert handler.targets_from_event({"foo": 1}) == ([], [])


def test_targets_flat_payload_and_cloudtrail_files():
    assert handler.targets_from_event({"bucketName": "app-data", "groupId": "sg-abc12345"}) == (
        ["app-data"],
        ["sg-abc12345"],
    )
    scheduled = json.loads((EVENTS / "scheduled.json").read_text())
    assert handler.targets_from_event(scheduled) == (None, None)
    cloudtrail = json.loads((EVENTS / "cloudtrail_ssh.json").read_text())
    assert handler.targets_from_event(cloudtrail) == ([], ["sg-0123456789abcdef0"])


def test_policy_removes_public_allow_and_keeps_service_and_tls_deny():
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PublicRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::victim-data/*",
            },
            {
                "Sid": "HttpsOnlyStillPublic",
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::victim-data/*",
                "Condition": {"Bool": {"aws:SecureTransport": "true"}},
            },
            {
                "Sid": "FromVpce",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::victim-data/*",
                "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-123"}},
            },
            {
                "Sid": "Delivery",
                "Effect": "Allow",
                "Principal": {"Service": "delivery.logs.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": "arn:aws:s3:::victim-data/*",
            },
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": ["arn:aws:s3:::victim-data", "arn:aws:s3:::victim-data/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
        ],
    }
    updated, changed = handler.remediate_policy_document(document, "victim-data")
    assert changed is True
    sids = [statement["Sid"] for statement in updated["Statement"]]
    assert sids == ["FromVpce", "Delivery", "DenyInsecureTransport"]


def test_policy_adds_tls_deny_when_missing():
    updated, changed = handler.remediate_policy_document(
        {"Version": "2012-10-17", "Statement": []},
        "victim-data",
    )
    assert changed is True
    assert handler.is_tls_deny(updated["Statement"][0])


def test_policy_without_public_allow_is_unchanged():
    document = {
        "Version": "2012-10-17",
        "Statement": [handler.tls_deny_statement("victim-data")],
    }
    _, changed = handler.remediate_policy_document(document, "victim-data")
    assert changed is False


def test_malformed_policy_is_detected():
    assert handler.parse_policy("{") is None
    assert handler.parse_policy('{"Statement": []}')["Statement"] == []


@pytest.mark.usefixtures("aws")
def test_restores_public_access_block_and_strips_public_policy():
    bucket = _bucket()
    s3 = _s3()
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "PublicList",
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:ListBucket",
                        "Resource": f"arn:aws:s3:::{bucket}",
                    }
                ],
            }
        ),
    )

    report = handler.handler({"bucketName": bucket}, None)
    assert report["errors"] == []
    outcome = report["buckets"][0]
    assert outcome["public_access_block"] == "fixed"
    assert outcome["policy"] == "fixed"

    block = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    assert all(block[key] is True for key in handler.DESIRED_PUBLIC_ACCESS_BLOCK)
    statements = _policy(bucket)["Statement"]
    assert all(statement["Effect"] != "Allow" or statement["Principal"] != "*" for statement in statements)
    assert any(handler.is_tls_deny(statement) for statement in statements)

    second = handler.handler({"bucketName": bucket}, None)
    assert second["buckets"][0]["public_access_block"] == "unchanged"
    assert second["buckets"][0]["policy"] == "unchanged"


@pytest.mark.usefixtures("aws")
def test_public_acl_is_replaced_by_bucket_owner_enforced():
    bucket = _bucket("acl-victim")
    s3 = _s3()
    s3.put_bucket_acl(Bucket=bucket, ACL="public-read")
    report = handler.handler({"bucketName": bucket}, None)
    assert report["errors"] == []
    assert report["buckets"][0]["ownership"] == "fixed"
    controls = s3.get_bucket_ownership_controls(Bucket=bucket)
    rules = controls["OwnershipControls"]["Rules"]
    assert rules[0]["ObjectOwnership"] == "BucketOwnerEnforced"


@pytest.mark.usefixtures("aws")
def test_invalid_bucket_name_is_reported_and_not_raised():
    report = handler.handler({"bucketName": "../etc/passwd"}, None)
    assert report["buckets"] == []
    assert report["errors"][0]["resource"] == "../etc/passwd"


@pytest.mark.usefixtures("aws")
def test_revokes_public_ssh_and_keeps_internal_and_https():
    _, group_id = _security_group()
    _ingress(
        group_id,
        {
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.42.0.0/16"}],
        },
    )
    _ingress(
        group_id,
        {
            "IpProtocol": "tcp",
            "FromPort": 443,
            "ToPort": 443,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        },
    )
    _ec2().authorize_security_group_egress(
        GroupId=group_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    report = handler.handler({"groupId": group_id}, None)
    assert report["errors"] == []
    outcome = report["security_groups"][0]
    assert outcome["revoked_ingress"] == 1
    assert outcome["revoked_egress"] >= 1

    group = _permissions(group_id)
    ssh_ranges = []
    https_ranges = []
    for permission in group["IpPermissions"]:
        if permission.get("FromPort") == 22:
            ssh_ranges.extend(item["CidrIp"] for item in permission.get("IpRanges", []))
        if permission.get("FromPort") == 443:
            https_ranges.extend(item["CidrIp"] for item in permission.get("IpRanges", []))
    assert "0.0.0.0/0" not in ssh_ranges
    assert "10.42.0.0/16" in ssh_ranges
    assert "0.0.0.0/0" in https_ranges
    egress_public_ssh = [
        permission
        for permission in group["IpPermissionsEgress"]
        if handler.rule_exposes_ssh(permission)
    ]
    assert egress_public_ssh == []


@pytest.mark.usefixtures("aws")
def test_revokes_ipv6_and_port_range_and_all_protocols():
    _, wide = _security_group()
    _ingress(
        wide,
        {
            "IpProtocol": "tcp",
            "FromPort": 0,
            "ToPort": 65535,
            "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
        },
    )
    report = handler.handler({"groupId": wide}, None)
    assert report["security_groups"][0]["revoked_ingress"] == 1
    assert not any(handler.rule_exposes_ssh(item) for item in _permissions(wide)["IpPermissions"])

    _, any_proto = _security_group()
    _ingress(any_proto, {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]})
    report = handler.handler({"groupId": any_proto}, None)
    assert report["security_groups"][0]["revoked_ingress"] == 1


@pytest.mark.usefixtures("aws")
def test_cloudtrail_event_fixes_only_the_named_group():
    _, first = _security_group()
    _, second = _security_group()
    rule = {
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }
    _ingress(first, rule)
    _ingress(second, rule)
    event = {
        "detail-type": "AWS API Call via CloudTrail",
        "source": "aws.ec2",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {"groupId": first},
        },
    }
    report = handler.handler(event, None)
    assert [item["group_id"] for item in report["security_groups"]] == [first]
    first_group = _permissions(first)
    second_group = _permissions(second)
    assert not any(handler.rule_exposes_ssh(item) for item in first_group["IpPermissions"])
    assert any(handler.rule_exposes_ssh(item) for item in second_group["IpPermissions"])


@pytest.mark.usefixtures("aws")
def test_udp_22_is_not_treated_as_ssh():
    permission = {
        "IpProtocol": "udp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }
    assert handler.rule_exposes_ssh(permission) is False


@pytest.mark.usefixtures("aws")
def test_scan_fixes_bucket_and_security_group_together():
    bucket = _bucket("scan-victim")
    _s3().delete_public_access_block(Bucket=bucket)
    _, group_id = _security_group()
    _ingress(
        group_id,
        {
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        },
    )
    report = handler.handler({"scan": True}, None)
    assert report["errors"] == []
    buckets = {item["bucket"]: item for item in report["buckets"]}
    assert buckets[bucket]["public_access_block"] == "fixed"
    assert any(item["group_id"] == group_id and item["revoked_ingress"] >= 1 for item in report["security_groups"])
