terraform {
  required_version = ">= 1.6.0"

  required_providers {
    keycloak = {
      source  = "keycloak/keycloak"
      version = "~> 5.0"
    }
  }
}

provider "keycloak" {
  client_id = "admin-cli"
  username  = var.keycloak_admin_user
  password  = var.keycloak_admin_password
  url       = var.keycloak_url
}

resource "keycloak_realm" "accessplane" {
  realm                    = "accessplane"
  enabled                  = true
  display_name             = "AccessPlane Zero-Trust IAM"
  login_with_email_allowed = true
  duplicate_emails_allowed = false
  reset_password_allowed   = true
  password_policy          = "length(14) and upperCase(1) and digits(1) and specialChars(1) and notUsername"
  sso_session_idle_timeout = "30m"
  sso_session_max_lifespan = "8h"
  access_token_lifespan    = "5m"

  security_defenses {
    brute_force_detection {
      permanent_lockout                = false
      max_login_failures               = 5
      wait_increment_seconds           = 60
      quick_login_check_milli_seconds  = 1000
      minimum_quick_login_wait_seconds = 60
      max_failure_wait_seconds         = 900
      failure_reset_time_seconds       = 43200
    }
  }
}

# Declarative RBAC Groups (Least-Privilege Baseline Tiers)
resource "keycloak_group" "rbac_groups" {
  for_each = toset([
    "sec-admins",
    "sec-analysts",
    "cloud-engineers",
    "readonly-auditors",
    "finance-readers",
  ])

  realm_id = keycloak_realm.accessplane.id
  name     = each.value
}

# OAuth 2.0 / OIDC Client (Authorization Code + PKCE S256 enforced)
resource "keycloak_openid_client" "accessplane_app" {
  realm_id                     = keycloak_realm.accessplane.id
  client_id                    = "accessplane-portal"
  name                         = "AccessPlane JIT & Governance Portal"
  enabled                      = true
  access_type                  = "CONFIDENTIAL"
  standard_flow_enabled        = true
  direct_access_grants_enabled = false # Disable insecure ROPC password grant
  implicit_flow_enabled        = false # Disable legacy Implicit flow
  pkce_code_challenge_method   = "S256"

  valid_redirect_uris = [
    "${var.app_base_url}/auth/callback",
  ]
  web_origins = [
    var.app_base_url,
  ]
}

# Emit group membership claim into ID + Access tokens for RBAC enforcement
resource "keycloak_openid_group_membership_protocol_mapper" "groups_claim" {
  realm_id            = keycloak_realm.accessplane.id
  client_id           = keycloak_openid_client.accessplane_app.id
  name                = "groups-mapper"
  claim_name          = "groups"
  full_path           = false
  add_to_id_token     = true
  add_to_access_token = true
}

# Emit explicit tenant_scopes attribute into tokens to prevent CWE-441 / BOLA
resource "keycloak_openid_user_attribute_protocol_mapper" "tenant_scopes_claim" {
  realm_id            = keycloak_realm.accessplane.id
  client_id           = keycloak_openid_client.accessplane_app.id
  name                = "tenant-scopes-mapper"
  user_attribute      = "tenant_scopes"
  claim_name          = "tenant_scopes"
  claim_value_type    = "String"
  multivalued         = true
  add_to_id_token     = true
  add_to_access_token = true
}

# SAML 2.0 Enterprise SSO Client (Simulates AWS IAM Identity Center / SaaS SP)
resource "keycloak_saml_client" "enterprise_aws_sso" {
  realm_id                    = keycloak_realm.accessplane.id
  client_id                   = "urn:amazon:webservices:accessplane-demo"
  name                        = "Enterprise Cloud SAML 2.0 SP"
  enabled                     = true
  sign_documents              = true
  sign_assertions             = true
  signature_algorithm         = "RSA_SHA256"
  name_id_format              = "email"
  root_url                    = var.app_base_url
  valid_redirect_uris         = ["${var.app_base_url}/saml/acs"]
  assertion_consumer_post_url = "${var.app_base_url}/saml/acs"
}
