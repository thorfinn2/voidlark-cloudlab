locals {
  common_tags = {
    Project   = "voidlark-cloudlab"
    Owner     = "void-lark"
    ManagedBy = "terraform"
  }

  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.name

  bucket_app         = "${var.name_prefix}-app-data-${local.account_id}"
  bucket_flow_logs   = "${var.name_prefix}-flow-logs-${local.account_id}"
  bucket_access_logs = "${var.name_prefix}-access-logs-${local.account_id}"
  bucket_cloudtrail  = "${var.name_prefix}-cloudtrail-${local.account_id}"

  flow_logs_bucket_arn   = "arn:aws:s3:::${local.bucket_flow_logs}"
  access_logs_bucket_arn = "arn:aws:s3:::${local.bucket_access_logs}"
  cloudtrail_bucket_arn  = "arn:aws:s3:::${local.bucket_cloudtrail}"

  az_a = "${var.aws_region}a"
  az_b = "${var.aws_region}b"

  # newbits=8 on a /16 gives the /24 plan documented in the README
  # (10.42.1.0/24, 10.42.2.0/24, 10.42.11.0/24, 10.42.12.0/24).
  public_subnet_cidrs = [
    cidrsubnet(var.vpc_cidr, 8, 1),
    cidrsubnet(var.vpc_cidr, 8, 2),
  ]
  private_subnet_cidrs = [
    cidrsubnet(var.vpc_cidr, 8, 11),
    cidrsubnet(var.vpc_cidr, 8, 12),
  ]

  trail_name = "${var.name_prefix}-trail"
  trail_arn  = "arn:aws:cloudtrail:${local.region}:${local.account_id}:trail/${local.trail_name}"

  remediation_log_group = "/voidlark/remediation"
  cloudtrail_log_group  = "/voidlark/cloudtrail"
}

data "aws_caller_identity" "current" {}

data "aws_region" "current" {}
