package main

import rego.v1

deny contains msg if {
	some resource in input.resource_changes
	resource.type == "vault_database_secret_backend_connection"
	some role in resource.change.after.allowed_roles
	role == "*"
	msg := sprintf("%s must not allow wildcard database roles", [resource.address])
}

deny contains msg if {
	some resource in input.resource_changes
	resource.type == "vault_database_secret_backend_connection"
	some pg in resource.change.after.postgresql
	pg.password != null
	pg.password != ""
	msg := sprintf("%s must use write-only password_wo instead of plaintext password", [resource.address])
}

deny contains msg if {
	some resource in input.resource_changes
	resource.type == "vault_database_secret_backend_role"
	resource.change.after.default_ttl > 600
	msg := sprintf("%s default_ttl exceeds 600 seconds", [resource.address])
}

deny contains msg if {
	some resource in input.resource_changes
	resource.type == "vault_kubernetes_auth_backend_role"
	some sa in resource.change.after.bound_service_account_names
	sa == "*"
	msg := sprintf("%s must not bind to wildcard service accounts", [resource.address])
}

_is_empty(val) if val == null

_is_empty(val) if val == ""

deny contains msg if {
	some resource in input.resource_changes
	resource.type == "vault_kubernetes_auth_backend_role"
	_is_empty(object.get(resource.change.after, "audience", ""))
	msg := sprintf("%s must pin a JWT audience claim", [resource.address])
}
