output "oidc_discovery_url" {
  description = "OpenID Connect discovery metadata endpoint for the AccessPlane realm."
  value       = "${var.keycloak_url}/realms/${keycloak_realm.accessplane.realm}/.well-known/openid-configuration"
}

output "oidc_jwks_url" {
  description = "JWKS public key endpoint used to verify RS256 OIDC JWTs."
  value       = "${var.keycloak_url}/realms/${keycloak_realm.accessplane.realm}/protocol/openid-connect/certs"
}

output "saml_metadata_url" {
  description = "SAML 2.0 IdP descriptor XML URL for enterprise SP federation."
  value       = "${var.keycloak_url}/realms/${keycloak_realm.accessplane.realm}/protocol/saml/descriptor"
}

output "rbac_groups" {
  description = "Declaratively provisioned RBAC group names."
  value       = sort(keys(keycloak_group.rbac_groups))
}
