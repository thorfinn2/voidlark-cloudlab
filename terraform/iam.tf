data "aws_iam_policy_document" "remediation_assume" {
  statement {
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role" "remediation" {
  name               = "${var.name_prefix}-remediate"
  assume_role_policy = data.aws_iam_policy_document.remediation_assume.json
}

data "aws_iam_policy_document" "remediation" {
  statement {
    sid       = "ListBuckets"
    actions   = ["s3:ListAllMyBuckets"]
    resources = ["*"]
  }

  statement {
    sid = "RepairBucketConfiguration"
    actions = [
      "s3:GetBucketPublicAccessBlock",
      "s3:PutBucketPublicAccessBlock",
      "s3:GetBucketPolicy",
      "s3:PutBucketPolicy",
      "s3:DeleteBucketPolicy",
      "s3:GetBucketAcl",
      "s3:GetBucketOwnershipControls",
      "s3:PutBucketOwnershipControls",
    ]
    # Every bucket, on purpose: the victim is not known ahead of time.
    # Object ARNs are not included. The deny below blocks data-plane calls
    # even if a later statement is widened by mistake.
    resources = ["arn:aws:s3:::*"]
  }

  statement {
    sid    = "DenyObjectData"
    effect = "Deny"
    actions = [
      "s3:GetObject",
      "s3:GetObjectVersion",
      "s3:PutObject",
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
    ]
    resources = ["arn:aws:s3:::*/*"]
  }

  statement {
    sid       = "ReadSecurityGroups"
    actions   = ["ec2:DescribeSecurityGroups"]
    resources = ["*"]
  }

  statement {
    sid = "ClosePublicSsh"
    actions = [
      "ec2:RevokeSecurityGroupIngress",
      "ec2:RevokeSecurityGroupEgress",
    ]
    resources = ["arn:aws:ec2:${local.region}:${local.account_id}:security-group/*"]
  }

  statement {
    sid = "WriteOwnLogs"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = [
      aws_cloudwatch_log_group.remediation.arn,
      "${aws_cloudwatch_log_group.remediation.arn}:*",
    ]
  }

  statement {
    sid       = "SendToDlq"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.dlq.arn]
  }

  statement {
    sid = "UseLabCmk"
    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey",
      "kms:DescribeKey",
    ]
    resources = [aws_kms_key.data.arn]
  }
}

resource "aws_iam_role_policy" "remediation" {
  name   = "${var.name_prefix}-remediate"
  role   = aws_iam_role.remediation.id
  policy = data.aws_iam_policy_document.remediation.json
}
