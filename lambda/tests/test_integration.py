"""Invoke the deployed function against LocalStack.

Skipped unless LocalStack answers on LOCALSTACK_ENDPOINT (default
http://localhost:4566). When that variable is set, a dead endpoint is a
failure rather than a skip, so CI cannot go green by accident.
"""

from __future__ import annotations

import json
import os
import urllib.request

import boto3
import pytest
from botocore.config import Config
from botocore.exceptions import ClientError

import handler

pytestmark = pytest.mark.integration

ENDPOINT = os.environ.get("LOCALSTACK_ENDPOINT", "http://localhost:4566")
REGION = os.environ.get("AWS_DEFAULT_REGION", "eu-west-3")
VICTIM_BUCKET = "voidlark-victim"


def _localstack_up() -> bool:
    try:
        with urllib.request.urlopen(f"{ENDPOINT}/_localstack/health", timeout=3) as response:
            return response.status == 200
    except Exception:
        return False


@pytest.fixture
def localstack():
    if _localstack_up():
        return
    if os.environ.get("LOCALSTACK_ENDPOINT"):
        pytest.fail(f"LOCALSTACK_ENDPOINT={ENDPOINT} ne répond pas")
    pytest.skip("LocalStack n'est pas démarré")


def _session() -> boto3.session.Session:
    return boto3.session.Session(
        aws_access_key_id="test",
        aws_secret_access_key="test",
        region_name=REGION,
    )


def _client(service: str):
    config = Config(read_timeout=300, connect_timeout=10, retries={"max_attempts": 2})
    if service == "s3":
        config = Config(
            read_timeout=60,
            connect_timeout=10,
            s3={"addressing_style": "path"},
            retries={"max_attempts": 2},
        )
    return _session().client(service, endpoint_url=ENDPOINT, config=config)


def _delete_bucket(s3, name: str) -> None:
    try:
        s3.delete_bucket(Bucket=name)
    except ClientError:
        return


def test_deployed_function_fixes_public_bucket_and_open_ssh(localstack):
    del localstack
    s3 = _client("s3")
    ec2 = _client("ec2")
    lam = _client("lambda")

    functions = lam.list_functions().get("Functions", [])
    names = [item["FunctionName"] for item in functions if item["FunctionName"].startswith("voidlark-remediat")]
    assert names, "la fonction de remédiation n'est pas déployée"
    function_name = names[0]

    _delete_bucket(s3, VICTIM_BUCKET)
    s3.create_bucket(
        Bucket=VICTIM_BUCKET,
        CreateBucketConfiguration={"LocationConstraint": REGION},
    )
    s3.put_public_access_block(
        Bucket=VICTIM_BUCKET,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )
    s3.put_bucket_policy(
        Bucket=VICTIM_BUCKET,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "PublicRead",
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": f"arn:aws:s3:::{VICTIM_BUCKET}/*",
                    }
                ],
            }
        ),
    )

    vpc_id = ec2.create_vpc(CidrBlock="10.99.0.0/16")["Vpc"]["VpcId"]
    group_id = ec2.create_security_group(
        GroupName="voidlark-victim",
        Description="groupe volontairement ouvert pour le test",
        VpcId=vpc_id,
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.8.0.0/16"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
        ],
    )

    app_buckets = [
        item["Name"]
        for item in s3.list_buckets().get("Buckets", [])
        if item["Name"].startswith("voidlark-app-data-")
    ]
    assert app_buckets, "le bucket applicatif du lab est introuvable"
    app_policy_before = s3.get_bucket_policy(Bucket=app_buckets[0])["Policy"]

    try:
        response = lam.invoke(
            FunctionName=function_name,
            Payload=json.dumps({"scan": True}).encode("utf-8"),
        )
        payload = json.loads(response["Payload"].read() or b"{}")
        assert "FunctionError" not in response, payload
        assert payload["errors"] == []

        app = next(item for item in payload["buckets"] if item["bucket"] == app_buckets[0])
        assert app["policy"] == "unchanged"
        assert app["public_access_block"] == "unchanged"
        assert s3.get_bucket_policy(Bucket=app_buckets[0])["Policy"] == app_policy_before

        victim = next(item for item in payload["buckets"] if item["bucket"] == VICTIM_BUCKET)
        assert victim["public_access_block"] == "fixed"
        assert victim["policy"] == "fixed"
        block = s3.get_public_access_block(Bucket=VICTIM_BUCKET)["PublicAccessBlockConfiguration"]
        assert all(block[key] is True for key in handler.DESIRED_PUBLIC_ACCESS_BLOCK)
        statements = json.loads(s3.get_bucket_policy(Bucket=VICTIM_BUCKET)["Policy"])["Statement"]
        assert not any(
            statement.get("Effect") == "Allow" and statement.get("Principal") in ("*", {"AWS": "*"})
            for statement in statements
        )
        assert any(handler.is_tls_deny(statement) for statement in statements)

        group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
        ssh_cidrs = []
        https_cidrs = []
        for permission in group["IpPermissions"]:
            cidrs = [item["CidrIp"] for item in permission.get("IpRanges", [])]
            if permission.get("FromPort") == 22:
                ssh_cidrs.extend(cidrs)
            if permission.get("FromPort") == 443:
                https_cidrs.extend(cidrs)
        assert "0.0.0.0/0" not in ssh_cidrs
        assert "10.8.0.0/16" in ssh_cidrs
        assert "0.0.0.0/0" in https_cidrs
        assert not any(handler.rule_exposes_ssh(permission) for permission in group["IpPermissionsEgress"])
    finally:
        try:
            ec2.delete_security_group(GroupId=group_id)
        except ClientError:
            pass
        try:
            ec2.delete_vpc(VpcId=vpc_id)
        except ClientError:
            pass
        _delete_bucket(s3, VICTIM_BUCKET)
