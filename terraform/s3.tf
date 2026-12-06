data "aws_iam_policy_document" "access_logs" {
  statement {
    sid    = "S3ServerAccessLogs"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }

    actions   = ["s3:PutObject"]
    resources = ["${local.access_logs_bucket_arn}/*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:s3:::${var.name_prefix}-*"]
    }
  }
}

data "aws_iam_policy_document" "flow_logs_delivery" {
  statement {
    sid    = "AWSLogDeliveryWrite"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }

    actions   = ["s3:PutObject"]
    resources = ["${local.flow_logs_bucket_arn}/AWSLogs/${local.account_id}/*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:logs:${local.region}:${local.account_id}:*"]
    }
  }

  statement {
    sid    = "AWSLogDeliveryAclCheck"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }

    actions = [
      "s3:GetBucketAcl",
      "s3:ListBucket",
    ]
    resources = [local.flow_logs_bucket_arn]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:logs:${local.region}:${local.account_id}:*"]
    }
  }
}

module "access_logs_bucket" {
  source = "./modules/secure_bucket"

  bucket_name            = local.bucket_access_logs
  kms_key_arn            = aws_kms_key.data.arn
  access_logs_prefix     = "self/"
  additional_policy_json = data.aws_iam_policy_document.access_logs.json
}

module "app_bucket" {
  source = "./modules/secure_bucket"

  bucket_name        = local.bucket_app
  kms_key_arn        = aws_kms_key.data.arn
  access_logs_bucket = module.access_logs_bucket.bucket_id
  access_logs_prefix = "app/"

  depends_on = [module.access_logs_bucket]
}

module "flow_logs_bucket" {
  source = "./modules/secure_bucket"

  bucket_name            = local.bucket_flow_logs
  kms_key_arn            = aws_kms_key.data.arn
  access_logs_bucket     = module.access_logs_bucket.bucket_id
  access_logs_prefix     = "flow/"
  additional_policy_json = data.aws_iam_policy_document.flow_logs_delivery.json

  depends_on = [module.access_logs_bucket]
}
