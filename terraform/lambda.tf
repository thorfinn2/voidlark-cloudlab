data "archive_file" "remediation" {
  type        = "zip"
  source_file = "${path.module}/../lambda/remediation/handler.py"
  output_path = "${path.module}/.build/remediation.zip"
}

resource "aws_cloudwatch_log_group" "remediation" {
  name              = local.remediation_log_group
  retention_in_days = 365
  kms_key_id        = aws_kms_key.data.arn
}

resource "aws_sqs_queue" "dlq" {
  name                              = "${var.name_prefix}-remediation-dlq"
  kms_master_key_id                 = aws_kms_key.data.id
  kms_data_key_reuse_period_seconds = 300
  message_retention_seconds         = 1209600
}

resource "aws_lambda_function" "remediation" {
  #checkov:skip=CKV_AWS_117:Attacher la fonction à un VPC exige des ENI et, sur AWS, un chemin vers l'API. LocalStack n'émule pas cet attachement de façon fiable. La fonction ne fait que des appels d'API.
  #checkov:skip=CKV_AWS_272:Pas de profil de signature. Signer n'est pas disponible sur l'image Community utilisée en CI.
  function_name = "${var.name_prefix}-remediate"
  description   = "Ferme un bucket S3 public ou une regle SSH 0.0.0.0/0"
  role          = aws_iam_role.remediation.arn
  runtime       = "python3.12"
  handler       = "handler.handler"
  architectures = ["x86_64"]
  memory_size   = 256
  timeout       = 60

  filename         = data.archive_file.remediation.output_path
  source_code_hash = data.archive_file.remediation.output_base64sha256

  reserved_concurrent_executions = 5
  kms_key_arn                    = aws_kms_key.data.arn

  # LocalStack 4.14 stores this key on create and then omits it on read.
  # Without ignore_changes every plan would set it again. On AWS the value stays.
  lifecycle {
    ignore_changes = [kms_key_arn]
  }

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = {
      LOG_LEVEL = "INFO"
    }
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.dlq.arn
  }

  depends_on = [
    aws_iam_role_policy.remediation,
    aws_cloudwatch_log_group.remediation,
  ]
}
