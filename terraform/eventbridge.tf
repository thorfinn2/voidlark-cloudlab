resource "aws_cloudwatch_event_rule" "api" {
  name        = "${var.name_prefix}-misconfig-api"
  description = "Appels d'API qui peuvent rendre un bucket public ou ouvrir SSH, plus l'evenement de demo du lab"

  event_pattern = jsonencode({
    source      = ["aws.s3", "aws.ec2", "voidlark.lab"]
    detail-type = ["AWS API Call via CloudTrail", "VoidLark Remediation Request"]
  })
}

resource "aws_cloudwatch_event_rule" "scan" {
  name                = "${var.name_prefix}-misconfig-scan"
  description         = "Filet de securite : reparcours les buckets et les security groups"
  schedule_expression = "rate(15 minutes)"
}

resource "aws_cloudwatch_event_target" "api" {
  rule = aws_cloudwatch_event_rule.api.name
  arn  = aws_lambda_function.remediation.arn

  dead_letter_config {
    arn = aws_sqs_queue.dlq.arn
  }

  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 2
  }

  depends_on = [aws_sqs_queue_policy.dlq]
}

resource "aws_cloudwatch_event_target" "scan" {
  rule = aws_cloudwatch_event_rule.scan.name
  arn  = aws_lambda_function.remediation.arn

  dead_letter_config {
    arn = aws_sqs_queue.dlq.arn
  }

  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 2
  }

  depends_on = [aws_sqs_queue_policy.dlq]
}

resource "aws_lambda_permission" "api" {
  statement_id  = "AllowEventBridgeApi"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.api.arn
}

resource "aws_lambda_permission" "scan" {
  statement_id  = "AllowEventBridgeScan"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.scan.arn
}

data "aws_iam_policy_document" "dlq" {
  statement {
    sid    = "AllowEventBridge"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.dlq.arn]

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values = [
        aws_cloudwatch_event_rule.api.arn,
        aws_cloudwatch_event_rule.scan.arn,
      ]
    }
  }
}

resource "aws_sqs_queue_policy" "dlq" {
  queue_url = aws_sqs_queue.dlq.id
  policy    = data.aws_iam_policy_document.dlq.json
}
