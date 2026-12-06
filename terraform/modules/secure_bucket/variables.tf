variable "bucket_name" {
  type        = string
  description = "Nom du bucket. Unique dans le compte émulé."
}

variable "kms_key_arn" {
  type        = string
  description = "CMK utilisée pour le chiffrement par défaut (SSE-KMS)."
}

variable "access_logs_bucket" {
  type        = string
  description = "Bucket cible des server access logs. Vide : ce bucket se journalise lui-même."
  default     = ""
}

variable "access_logs_prefix" {
  type        = string
  description = "Préfixe des server access logs."
  default     = "s3-access/"
}

variable "additional_policy_json" {
  type        = string
  description = "Document IAM JSON fusionné avec le refus du transport non TLS. Vide : refus TLS seul."
  default     = ""
}

variable "force_destroy" {
  type        = bool
  description = "Autorise la destruction d'un bucket non vide. Réservé au lab jetable."
  default     = true
}
