package gateway.authz

import rego.v1

allowed_roles := {"support-agent", "readonly-analyst"}

allowed_servers := {"tickets", "customers-db", "notifier", "utils"}

ticket_id_pattern := `^TKT-[0-9]{1,6}$`

currency_pattern := `^[A-Z]{3}$`

allowed_webhook_prefix := "http://internal-slack.mcp-testbed.svc.cluster.local/"

default allow := false

decision := {
	"allow": allow,
	"reason": decision_reason,
}

decision_reason := "allowed" if {
	allow
} else := reason if {
	some reason in deny_reasons
} else := "denied by default policy"

# Discovery methods are allowed for recognized roles against registered servers.
allow if {
	input.agent_role in allowed_roles
	input.target_server in allowed_servers
	input.mcp_method in {"tools/list", "server/discover"}
}

allow if {
	input.mcp_method == "tools/call"
	input.agent_role in allowed_roles
	input.target_server == "tickets"
	input.tool_name == "list_tickets"
	valid_optional_limit(object.get(input.arguments, "limit", 20))
}

allow if {
	input.mcp_method == "tools/call"
	input.agent_role in allowed_roles
	input.target_server == "tickets"
	input.tool_name == "get_ticket"
	regex.match(ticket_id_pattern, object.get(input.arguments, "ticket_id", ""))
}

allow if {
	input.mcp_method == "tools/call"
	input.agent_role in allowed_roles
	input.target_server == "customers-db"
	input.tool_name == "query_customer_by_ticket"
	regex.match(ticket_id_pattern, object.get(input.arguments, "ticket_id", ""))
}

# Only readonly-analyst can run ad-hoc SQL; support-agent is restricted to ticket-scoped lookups.
allow if {
	input.mcp_method == "tools/call"
	input.agent_role == "readonly-analyst"
	input.target_server == "customers-db"
	input.tool_name == "run_readonly_sql"
	q := object.get(input.arguments, "query", "")
	is_string(q)
	count(q) > 0
	count(q) <= 1024
}

allow if {
	input.mcp_method == "tools/call"
	input.agent_role == "support-agent"
	input.target_server == "notifier"
	input.tool_name == "send_notification"
	url := object.get(input.arguments, "webhook_url", "")
	msg := object.get(input.arguments, "message", "")
	is_string(url)
	startswith(url, allowed_webhook_prefix)
	not contains(url, "@")
	not contains(url, "..")
	is_string(msg)
	count(msg) > 0
	count(msg) <= 4096
}

allow if {
	input.mcp_method == "tools/call"
	input.agent_role in allowed_roles
	input.target_server == "utils"
	input.tool_name == "convert_currency"
	is_number(object.get(input.arguments, "amount", null))
	regex.match(currency_pattern, object.get(input.arguments, "from_currency", ""))
	regex.match(currency_pattern, object.get(input.arguments, "to_currency", ""))
}

allow if {
	input.mcp_method == "tools/call"
	input.agent_role in allowed_roles
	input.target_server == "utils"
	input.tool_name == "format_date"
	d := object.get(input.arguments, "iso_date", "")
	is_string(d)
	count(d) > 0
}

valid_optional_limit(v) if {
	is_number(v)
	v >= 1
	v <= 100
}

deny_reasons contains "unknown agent_role" if {
	not input.agent_role in allowed_roles
}

deny_reasons contains "tool run_readonly_sql denied for role" if {
	input.mcp_method == "tools/call"
	input.tool_name == "run_readonly_sql"
	input.agent_role != "readonly-analyst"
}

deny_reasons contains "egress webhook_url not allowlisted" if {
	input.mcp_method == "tools/call"
	input.tool_name == "send_notification"
	url := object.get(input.arguments, "webhook_url", "")
	not startswith(url, allowed_webhook_prefix)
}

deny_reasons contains "invalid ticket_id format" if {
	input.mcp_method == "tools/call"
	input.tool_name in {"get_ticket", "query_customer_by_ticket"}
	not regex.match(ticket_id_pattern, object.get(input.arguments, "ticket_id", ""))
}
