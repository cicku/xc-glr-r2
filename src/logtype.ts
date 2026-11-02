export type LogType = "request-logs" | "security-events" | "audit-logs" | "dns-request-logs" | "unknown";
export type KnownLogType = Exclude<LogType, "unknown">;

export const LOG_TYPE_NAMES: Readonly<Record<KnownLogType, string>> = {
  "request-logs": "request logs",
  "security-events": "security events",
  "audit-logs": "audit logs",
  "dns-request-logs": "DNS request logs",
};

export const KNOWN_LOG_TYPES = Object.keys(LOG_TYPE_NAMES) as readonly KnownLogType[];

const MARKERS: readonly (readonly [field: string, type: LogType])[] = [
  ["sec_event_type", "security-events"],
  ["dns_zone_name", "dns-request-logs"],
  ["vh_type", "request-logs"],
  ["rpc", "audit-logs"],
];

export function isKnownLogType(value: unknown): value is KnownLogType {
  return KNOWN_LOG_TYPES.some((type) => type === value);
}

export function logTypeOf(record: Record<string, unknown>): LogType {
  for (const [field, type] of MARKERS) {
    if (Object.hasOwn(record, field)) {
      return type;
    }
  }
  return typeof record.tag === "string" && record.tag.endsWith("audit") ? "audit-logs" : "unknown";
}

export function inNamespace(record: Record<string, unknown>, namespace: string): boolean {
  return Object.hasOwn(record, "namespace") ? record.namespace === namespace : Object.hasOwn(record, "dns_zone_name");
}
