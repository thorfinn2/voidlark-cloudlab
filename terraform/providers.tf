# Credentials are the LocalStack dummy pair, not a secret.
# `tflocal` merges an override that points every service endpoint at
# http://localhost:4566. Running plain `terraform apply` with these keys
# cannot reach a real account.
provider "aws" {
  region = var.aws_region

  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  s3_use_path_style           = true

  default_tags {
    tags = local.common_tags
  }
}

provider "archive" {}
