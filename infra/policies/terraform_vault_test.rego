package main

import rego.v1

test_allows_least_privilege_vault_plan if {
	plan := {"resource_changes": [
		{
			"address": "vault_database_secret_backend_connection.customers_postgres",
			"type": "vault_database_secret_backend_connection",
			"change": {"after": {
				"allowed_roles": ["customers-readonly"],
				"postgresql": [{"password": null}],
			}},
		},
		{
			"address": "vault_database_secret_backend_role.customers_readonly",
			"type": "vault_database_secret_backend_role",
			"change": {"after": {"default_ttl": 300}},
		},
		{
			"address": "vault_kubernetes_auth_backend_role.gateway",
			"type": "vault_kubernetes_auth_backend_role",
			"change": {"after": {
				"bound_service_account_names": ["k8s-mcp-gateway"],
				"audience": "vault",
			}},
		},
	]}
	count(deny) == 0 with input as plan
}

test_denies_wildcard_roles_and_missing_audience if {
	plan := {"resource_changes": [
		{
			"address": "vault_database_secret_backend_connection.bad",
			"type": "vault_database_secret_backend_connection",
			"change": {"after": {
				"allowed_roles": ["*"],
				"postgresql": [{"password": "plaintext-password"}],
			}},
		},
		{
			"address": "vault_kubernetes_auth_backend_role.bad",
			"type": "vault_kubernetes_auth_backend_role",
			"change": {"after": {
				"bound_service_account_names": ["*"],
				"audience": "",
			}},
		},
	]}
	count(deny) == 4 with input as plan
}
