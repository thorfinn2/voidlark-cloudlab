output "vpc_id" {
  description = "Identifiant du VPC."
  value       = aws_vpc.lab.id
}

output "public_subnet_ids" {
  description = "Sous-réseaux publics, routés vers la passerelle Internet. Aucune IP publique n'est attribuée automatiquement."
  value       = [aws_subnet.public_a.id, aws_subnet.public_b.id]
}

output "private_subnet_ids" {
  description = "Sous-réseaux privés. Pas de route par défaut ; S3 passe par le gateway endpoint."
  value       = [aws_subnet.private_a.id, aws_subnet.private_b.id]
}

output "app_security_group_id" {
  description = "Security group du profil applicatif."
  value       = aws_security_group.app.id
}

output "admin_security_group_id" {
  description = "Security group du profil d'administration. SSH limité à admin_cidr."
  value       = aws_security_group.admin.id
}

output "app_bucket_name" {
  description = "Bucket de données, chiffré, versionné, non public."
  value       = module.app_bucket.bucket_id
}

output "flow_logs_bucket_name" {
  description = "Bucket de destination des VPC flow logs."
  value       = module.flow_logs_bucket.bucket_id
}

output "access_logs_bucket_name" {
  description = "Bucket des server access logs S3."
  value       = module.access_logs_bucket.bucket_id
}

output "kms_key_arn" {
  description = "CMK du lab."
  value       = aws_kms_key.data.arn
}

output "remediation_function_name" {
  description = "Nom de la fonction de remédiation."
  value       = aws_lambda_function.remediation.function_name
}

output "s3_vpc_endpoint_id" {
  description = "Gateway endpoint S3 associé à la table de routage privée."
  value       = aws_vpc_endpoint.s3.id
}

output "cloudtrail_name" {
  description = "Nom du trail, ou null si enable_cloudtrail est false."
  value       = try(aws_cloudtrail.lab[0].name, null)
}
