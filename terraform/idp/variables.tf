variable "keycloak_url" {
  description = "Base URL of the local or managed Keycloak instance."
  type        = string
  default     = "http://localhost:8080"
}

variable "keycloak_admin_user" {
  description = "Keycloak admin username (dev only; use secret manager in prod)."
  type        = string
  default     = "admin"
}

variable "keycloak_admin_password" {
  description = "Keycloak admin password (dev only; inject via TF_VAR_keycloak_admin_password)."
  type        = string
  sensitive   = true
  default     = "admin-dev-only"
}

variable "app_base_url" {
  description = "Base URL of the AccessPlane portal / API service."
  type        = string
  default     = "http://localhost:8000"
}
