import { digest, normalizeFingerprint } from "./auth";
import { foreignFields } from "./fields";
import { compileFilter, filterKeys, type Predicate } from "./filter";
import {
  createFormatter,
  csvHeader,
  type Formatter,
  isTimestampFormat,
  TIMESTAMP_FORMATS,
  type TimestampFormat,
} from "./format";
import { isKnownLogType, KNOWN_LOG_TYPES, type KnownLogType, LOG_TYPE_NAMES, type LogType } from "./logtype";
import { isBlank, isRecord, parseJson, perEnv } from "./util";

const PLACEHOLDERS = ["{type}", "{stream}"];

export interface RawSettings {
  INGEST_PATH?: unknown;
  KEEP_NAMESPACE?: unknown;
  R2_PREFIX?: unknown;
  COMPRESSION?: unknown;
  OUTPUT_TYPE?: unknown;
  TIMESTAMP_FORMAT?: unknown;
  FIELD_NAMES?: unknown;
  FILTER?: unknown;
  MTLS_FINGERPRINTS?: unknown;
}

export interface Settings {
  path: string | null;
  namespace: string | null;
  prefix: string;
  byType: boolean;
  logType: KnownLogType | null;
  gzip: boolean;
  extension: string;
  contentType: string;
  header: string | null;
  filters: ReadonlyMap<LogType, Predicate>;
  format: Formatter | null;
  fingerprints: ReadonlySet<string>;
}

export interface Config extends Settings {
  tokens: readonly ArrayBuffer[];
}

export const loadConfig = perEnv(readEnvConfig);

async function readEnvConfig(env: Env): Promise<Config> {
  const config = withTokens(readSettings(env), await Promise.all(parseTokens(env.XC_LOG_TOKEN).map(digest)));
  if (config.tokens.length === 0 && config.fingerprints.size === 0) {
    warnUnauthenticated("XC_LOG_TOKEN and MTLS_FINGERPRINTS are empty");
  }
  return config;
}

export function withTokens(settings: Settings, tokens: readonly ArrayBuffer[]): Config {
  return { ...settings, tokens };
}

export function warnUnauthenticated(reason: string): void {
  console.warn(
    JSON.stringify({
      message: "authentication disabled",
      detail: `${reason}, and the Worker accepts requests from any client`,
    }),
  );
}

export function normalizePath(path: string): string {
  return `/${path.replace(/^\/+|\/+$/g, "")}`;
}

export function prefixFor(settings: Settings, type: LogType | null, stream: string): string {
  return settings.prefix.replaceAll("{type}", type ?? "unknown").replaceAll("{stream}", stream);
}

function describe(value: unknown): string {
  return JSON.stringify(value) ?? String(value);
}

function compileTypedFilter(raw: unknown, type: KnownLogType, name: string): Predicate | null {
  const filter = compileFilter(raw, name);
  const foreign = filter === null ? [] : foreignFields(type, filterKeys(raw));
  if (foreign.length > 0) {
    throw new Error(`${name} names fields that ${LOG_TYPE_NAMES[type]} do not have: ${foreign.join(", ")}`);
  }
  return filter;
}

function compileFilters(raw: unknown, type: KnownLogType | null): Map<LogType, Predicate> {
  const filters = new Map<LogType, Predicate>();
  if (type !== null) {
    const filter = compileTypedFilter(raw, type, "FILTER");
    return filter === null ? filters : filters.set(type, filter);
  }
  if (isBlank(raw)) {
    return filters;
  }
  const entries = typeof raw === "string" ? parseJson(raw, "FILTER") : raw;
  if (!isRecord(entries) || Object.hasOwn(entries, "where")) {
    throw new Error('FILTER must name the log type of each filter, as in {"request-logs": {"where": …}}');
  }
  for (const [name, entry] of Object.entries(entries)) {
    if (!isKnownLogType(name)) {
      throw new Error(
        `FILTER names an unknown log type ${JSON.stringify(name)}; the log types are ${KNOWN_LOG_TYPES.join(", ")}`,
      );
    }
    const filter = compileTypedFilter(entry, name, `FILTER.${name}`);
    if (filter !== null) {
      filters.set(name, filter);
    }
  }
  return filters;
}

export function readSettings(raw: RawSettings, type: KnownLogType | null = null): Settings {
  const path = optionalText(raw.INGEST_PATH, "INGEST_PATH");
  const prefix = parsePrefix(raw.R2_PREFIX);
  const compression = raw.COMPRESSION;
  if (compression !== "gzip" && compression !== "uncompressed") {
    throw new Error(`COMPRESSION must be "gzip" or "uncompressed", not ${describe(compression)}`);
  }
  const outputType = raw.OUTPUT_TYPE;
  if (outputType !== "ndjson" && outputType !== "csv") {
    throw new Error(`OUTPUT_TYPE must be "ndjson" or "csv", not ${describe(outputType)}`);
  }
  const timestampFormat = parseTimestampFormat(raw.TIMESTAMP_FORMAT);
  const fieldNames = parseList(raw.FIELD_NAMES, "FIELD_NAMES");
  if (outputType === "csv" && fieldNames.length === 0) {
    throw new Error("OUTPUT_TYPE csv needs FIELD_NAMES to set the columns");
  }

  const gzip = compression === "gzip";
  const csv = outputType === "csv";
  const extension = csv ? ".csv" : ".ndjson";
  return {
    path: path === null ? null : normalizePath(path),
    namespace: optionalText(raw.KEEP_NAMESPACE, "KEEP_NAMESPACE")?.trim() || null,
    prefix,
    byType: prefix.includes("{type}"),
    logType: type,
    gzip,
    extension: gzip ? `${extension}.gz` : extension,
    contentType: gzip ? "application/gzip" : csv ? "text/csv" : "application/x-ndjson",
    header: csv ? csvHeader(fieldNames) : null,
    filters: compileFilters(raw.FILTER, type),
    format: createFormatter(outputType, fieldNames, timestampFormat),
    fingerprints: new Set(parseFingerprints(raw.MTLS_FINGERPRINTS)),
  };
}

function optionalText(raw: unknown, name: string): string | null {
  if (isBlank(raw)) {
    return null;
  }
  if (typeof raw !== "string") {
    throw new Error(`${name} must be text, not ${describe(raw)}`);
  }
  return raw;
}

export function parseTokens(raw: unknown): string[] {
  const text = optionalText(raw, "XC_LOG_TOKEN") ?? "";
  return [...new Set(text.split(/[\s,]+/).filter((token) => token !== ""))];
}

function parsePrefix(raw: unknown): string {
  const prefix = (optionalText(raw, "R2_PREFIX") ?? "").replace(/^\/+|\/+$/g, "");
  const unknown = prefix.match(/\{[^}]*\}/g)?.find((placeholder) => !PLACEHOLDERS.includes(placeholder));
  if (unknown !== undefined) {
    throw new Error(`R2_PREFIX supports only the ${PLACEHOLDERS.join(" and ")} placeholders, not ${unknown}`);
  }
  return prefix;
}

function parseTimestampFormat(raw: unknown): TimestampFormat | null {
  if (isBlank(raw)) {
    return null;
  }
  if (!isTimestampFormat(raw)) {
    throw new Error(`TIMESTAMP_FORMAT must be empty or one of ${TIMESTAMP_FORMATS.join(", ")}, not ${describe(raw)}`);
  }
  return raw;
}

export function parseList(raw: unknown, name: string): string[] {
  if (isBlank(raw)) {
    return [];
  }
  let list: unknown = raw;
  if (typeof raw === "string") {
    list = raw.trimStart().startsWith("[")
      ? parseJson(raw, name)
      : raw
          .split(",")
          .map((item) => item.trim())
          .filter((item) => item !== "");
  }
  if (!Array.isArray(list) || !list.every((item): item is string => typeof item === "string" && item !== "")) {
    throw new Error(`${name} must be a list of strings`);
  }
  return [...new Set(list)];
}

function parseFingerprints(raw: unknown): string[] {
  return parseList(raw, "MTLS_FINGERPRINTS").map((value) => {
    const fingerprint = normalizeFingerprint(value);
    if (!/^[0-9a-f]{64}$/.test(fingerprint)) {
      throw new Error(`MTLS_FINGERPRINTS entries must be SHA-256 fingerprints, not ${JSON.stringify(value)}`);
    }
    return fingerprint;
  });
}
