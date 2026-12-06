variable "aws_region" {
  type        = string
  description = "Région émulée. eu-west-3 (Paris) par défaut."
  default     = "eu-west-3"

  validation {
    condition     = can(regex("^[a-z]{2}-[a-z]+-\\d$", var.aws_region))
    error_message = "aws_region doit ressembler à eu-west-3."
  }
}

variable "name_prefix" {
  type        = string
  description = "Préfixe des noms. Minuscules, chiffres et tirets, 2 à 20 caractères."
  default     = "voidlark"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,19}$", var.name_prefix))
    error_message = "name_prefix doit commencer par une lettre et ne contenir que des minuscules, chiffres et tirets."
  }
}

variable "vpc_cidr" {
  type        = string
  description = "CIDR du VPC du lab."
  default     = "10.42.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0))
    error_message = "vpc_cidr doit être un CIDR IPv4 valide."
  }
}

variable "admin_cidr" {
  type        = string
  description = "Source autorisée pour le SSH d'administration. 0.0.0.0/0 et ::/0 sont refusés."
  default     = "10.42.0.0/16"

  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && !contains(["0.0.0.0/0", "::/0"], var.admin_cidr)
    error_message = "admin_cidr doit être un CIDR IPv4 précis. SSH depuis Internet est interdit."
  }
}

variable "enable_cloudtrail" {
  type        = bool
  description = "Crée le trail CloudTrail. L'image Community ne contient pas ce service : laisser false sauf licence Student ou Ultimate."
  default     = false
}
