export interface LatencyBreakdown {
  total: number;
  opa: number;
  vault: number;
  upstream: number;
  classifier: number;
  ratelimit: number;
}

export interface AuditEvent {
  timestamp: string;
  request_id: string;
  agent_sub: string;
  agent_role: string;
  target_server: string;
  mcp_method: string;
  tool_name?: string;
  schema_hash?: string;
  opa_decision_id?: string;
  opa_allow: boolean;
  vault_lease_id?: string;
  classifier_score: number;
  classifier_action?: string;
  dlp_redacted: boolean;
  rate_limited: boolean;
  status_code: number;
  block_reason?: string;
  block_layer?: string;
  latency_ms: LatencyBreakdown;
}

export interface ServerPinStatus {
  server: string;
  schema_hash: string;
  quarantined: boolean;
  tools: string[];
  last_verified: string;
}

export interface GatewayStatus {
  service: string;
  protocol_version: string;
  rate_limit_active: boolean;
  rate_limit_max: number;
  rate_limit_window: string;
  classifier_active: boolean;
  demo_api_enabled: boolean;
  servers: ServerPinStatus[];
}
