# traffic_type ALL records accepts and rejects. On AWS that is how you see
# a denied SSH attempt. LocalStack accepts the API call and does not produce
# log objects, because no packet is forwarded. See the README.
resource "aws_flow_log" "vpc" {
  log_destination          = module.flow_logs_bucket.bucket_arn
  log_destination_type     = "s3"
  traffic_type             = "ALL"
  vpc_id                   = aws_vpc.lab.id
  max_aggregation_interval = 600

  tags = {
    Name = "${var.name_prefix}-vpc-flow-logs"
  }

  depends_on = [module.flow_logs_bucket]
}
