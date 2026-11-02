import type { KnownLogType } from "./logtype";

export type FieldKind = "text" | "number" | "flag";

export interface FieldGroup {
  label: string;
  fields: readonly (readonly [name: string, kind: FieldKind])[];
}

function group(
  label: string,
  text: readonly string[],
  numbers: readonly string[] = [],
  flags: readonly string[] = [],
): FieldGroup {
  const fields = [
    ...text.map((name) => [name, "text"] as const),
    ...numbers.map((name) => [name, "number"] as const),
    ...flags.map((name) => [name, "flag"] as const),
  ];
  return { label, fields: fields.sort(([a], [b]) => a.localeCompare(b)) };
}

function under(parent: string, names: readonly string[]): string[] {
  return names.map((name) => `${parent}.${name}`);
}

const POLICY_HIT = "policy_hits.policy_hits";

const CLIENT = ["src_ip", "user", "country", "region", "city", "asn", "as_org", "network", "x_forwarded_for"];
const CLIENT_NUMBERS = ["src_port", "as_number", "latitude", "longitude"];
const TLS = ["sni", "tls_version", "tls_cipher_suite", "tls_fingerprint", "ja4_tls_fingerprint"];
const TIMING = [
  "duration_with_data_tx_delay",
  "duration_with_no_data_tx_delay",
  "rtt_downstream_seconds",
  "rtt_upstream_seconds",
  "time_to_first_downstream_tx_byte",
  "time_to_first_upstream_rx_byte",
  "time_to_first_upstream_tx_byte",
  "time_to_last_downstream_tx_byte",
  "time_to_last_upstream_rx_byte",
  "time_to_last_upstream_tx_byte",
];
const POLICY = [
  "policy_set",
  "policy",
  "policy_namespace",
  "policy_rule",
  "policy_rule_description",
  "result",
  "rate_limiter_action",
  "rate_limiter_user_id",
  "malicious_user_mitigate_action",
  "ip_risk",
  "ip_trustworthiness",
  "ip_threat_categories",
  "oas_request_properties",
  "oas_validation_action",
];

const REQUEST_LOGS = [
  group(
    "Request",
    [
      "method",
      "scheme",
      "protocol",
      "authority",
      "original_authority",
      "domain",
      "req_path",
      "original_path",
      "req_params",
      "req_headers",
      "req_body",
      "referer",
      "user_agent",
      "api_endpoint",
      "route_name",
      "req_id",
    ],
    ["req_size"],
  ),
  group(
    "Response",
    ["rsp_code_class", "rsp_code_details", "rsp_headers", "rsp_body", "response_flags"],
    ["rsp_code", "rsp_size"],
  ),
  group("Client", [...CLIENT, "direct_remote_ip"], CLIENT_NUMBERS),
  group("TLS", TLS, [], ["mtls"]),
  group("Device", ["browser_type", "device_type"]),
  group(
    "Connection",
    [
      "dst",
      "dst_instance",
      "dst_ip",
      "dst_site",
      "src",
      "src_instance",
      "src_site",
      "site",
      "proxy_type",
      "connection_state",
      "connected_time",
      "terminated_time",
    ],
    ["dst_port", "lb_port"],
  ),
  group("Timing", [], [...TIMING, "time_to_last_rx_byte", "total_duration_seconds"]),
  group(
    "Security",
    ["waf_action", "bot_class", ...under("bot_defense", ["automation_type", "insight", "recommendation"])],
    ["bot_defense.status_code"],
    ["has_sec_event", "bot_defense_js_injection"],
  ),
  group("Service policy", under(POLICY_HIT, [...POLICY, "policy_rules_matched_for_logging"]), [
    `${POLICY_HIT}.ip_trustscore`,
  ]),
  group(
    "Metadata",
    [
      "namespace",
      "tenant",
      "vh_name",
      "vh_type",
      "app_type",
      "messageid",
      "cluster_name",
      "hostname",
      "severity",
      "time",
    ],
    ["sample_rate"],
    ["timeseries_enabled"],
  ),
];

const SECURITY_EVENTS = [
  group(
    "Event",
    [
      "sec_event_type",
      "sec_event_name",
      "action",
      "recommended_action",
      "calculated_action",
      "severity",
      "req_risk",
      "req_risk_reasons",
    ],
    ["violation_rating"],
  ),
  group(
    "Request",
    [
      "method",
      "http_version",
      "scheme",
      "protocol",
      "authority",
      "original_authority",
      "domain",
      "req_path",
      "original_path",
      "req_params",
      "req_headers",
      "req_body",
      "user_agent",
      "api_endpoint",
      "req_id",
    ],
    ["req_size", "req_headers_size"],
  ),
  group(
    "Response",
    ["rsp_code_class", "rsp_code_details", "rsp_headers", "rsp_body", "response_flags"],
    ["rsp_code", "rsp_size"],
  ),
  group("Client", CLIENT, CLIENT_NUMBERS),
  group("TLS", TLS, [], ["mtls"]),
  group("Device", ["browser_type", "device_type"]),
  group(
    "Connection",
    ["dst", "dst_instance", "dst_ip", "dst_site", "src", "src_instance", "src_site", "site"],
    ["dst_port", "lb_port"],
  ),
  group("Timing", [], TIMING),
  group(
    "WAF",
    [
      "waf_mode",
      "enforcement_mode",
      "app_firewall_name",
      "attack_types.name",
      "cves",
      ...under("signatures", [
        "id_name",
        "name",
        "accuracy",
        "attack_type",
        "context",
        "matching_info",
        "risk",
        "state",
      ]),
      ...under("violations", ["name", "attack_type", "context", "matching_info", "state"]),
      ...under("threat_campaigns", ["id", "id_name", "name", "attack_type", "state"]),
      ...under("bot_info", ["name", "type", "classification", "anomaly"]),
      ...under("risk_score_info", [
        "source",
        "cve",
        "exploit_maturity",
        "availability_impact",
        "confidentiality_impact",
        "integrity_impact",
      ]),
    ],
    ["signatures.id", "risk_score_info.score", "risk_score_info.epss"],
  ),
  group("Bot defense", under("bot_defense", ["automation_type", "insight", "recommendation"])),
  group("API protection", [
    "oas_req_status",
    "oas_rsp_status",
    "jwt_status",
    "jwt_action",
    "jwt_missing_claim",
    ...under("violations", ["description", "field", "property", "value"]),
  ]),
  group("Service policy", under(POLICY_HIT, [...POLICY, "oas_response_properties", "oas_response_validation_action"]), [
    `${POLICY_HIT}.ip_trustscore`,
  ]),
  group(
    "Malicious user",
    ["threat_level", "summary_msg", "suspicion_log_type", "start_time", "end_time"],
    [
      "suspicion_score",
      "behavior_anomaly_score",
      "bot_defense_suspicion_score",
      "failed_login_suspicion_score",
      "forbidden_access_suspicion_score",
      "ip_reputation_suspicion_score",
      "rate_limit_suspicion_score",
      "waf_suspicion_score",
      "req_count",
      "err_count",
      "failed_login_count",
      "forbidden_access_count",
      "page_not_found_count",
      "rate_limiting_count",
      "waf_sec_event_count",
      "bot_defense_sec_event_count",
    ],
  ),
  group(
    "Metadata",
    [
      "namespace",
      "tenant",
      "vh_name",
      "vh_type",
      "vhost_id",
      "app_type",
      "messageid",
      "cluster_name",
      "hostname",
      "time",
    ],
    [],
    ["timeseries_enabled"],
  ),
];

const AUDIT_LOGS = [
  group("Event", ["message", "severity", "tag", "namespace", "time", "time_start", "trace_info", "messageid"]),
  group(
    "Request",
    ["method", "rpc", "req_path", "req_body", "req_error", "req_headers", "user_agent", "transport"],
    ["req_size"],
  ),
  group("Response", ["rsp_body"], ["rsp_code", "rsp_size", "rsp_seconds"]),
  group("Identity", ["user", "ctx_creatorid", "ctx_creatorcls", "peer_CN", "tenant", "original_tenant"]),
  group("Sign-in", ["provider", "task", "user_tenant"]),
  group("Routing", ["src", "src_site", "dst", "dst_site", "server_id", "site", "cluster_name", "hostname"]),
];

const DNS_REQUEST_LOGS = [
  group("Query", ["domain", "dns_zone_name", "query_type", "client_subnet", "country_code", "timestamp"]),
  group("Response", ["response_code", "responses"]),
];

export const FIELD_GROUPS: Readonly<Record<KnownLogType, readonly FieldGroup[]>> = {
  "request-logs": REQUEST_LOGS,
  "security-events": SECURITY_EVENTS,
  "audit-logs": AUDIT_LOGS,
  "dns-request-logs": DNS_REQUEST_LOGS,
};

function namesOf(groups: readonly FieldGroup[]): ReadonlySet<string> {
  return new Set(groups.flatMap(({ fields }) => fields.map(([name]) => name)));
}

const KNOWN_FIELDS: Readonly<Record<KnownLogType, ReadonlySet<string>>> = {
  "request-logs": namesOf(REQUEST_LOGS),
  "security-events": namesOf(SECURITY_EVENTS),
  "audit-logs": namesOf(AUDIT_LOGS),
  "dns-request-logs": namesOf(DNS_REQUEST_LOGS),
};

export function foreignFields(type: KnownLogType, keys: Iterable<string>): string[] {
  const known = KNOWN_FIELDS[type];
  return [...new Set(keys)].filter((key) => !known.has(key));
}
