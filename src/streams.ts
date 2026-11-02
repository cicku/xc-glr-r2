import { digest } from "./auth";
import { type Config, type RawSettings, readSettings, warnUnauthenticated, withTokens } from "./config";
import { KNOWN_LOG_TYPES, type KnownLogType } from "./logtype";
import { errorMessage, isRecord } from "./util";

export interface StreamSettings {
  keepNamespace: string;
  prefix: string;
  compression: "gzip" | "uncompressed";
  outputType: "ndjson" | "csv";
  timestampFormat: string;
  fieldNames: string[];
  filter: string;
  mtlsFingerprints: string[];
}

export interface StreamToken {
  id: string;
  digest: string;
  hint: string;
  created: string;
}

export interface Stream {
  id: string;
  name: string;
  type: KnownLogType;
  enabled: boolean;
  settings: StreamSettings;
  tokens: StreamToken[];
  created: string;
  updated: string;
}

export interface LoadedStream {
  stream: Stream;
  config: Config;
}

export class InputError extends Error {
  readonly status: 400 | 409;

  constructor(message: string, status: 400 | 409 = 400) {
    super(message);
    this.status = status;
  }
}

const DEFAULT_SETTINGS: Omit<StreamSettings, "prefix"> = {
  keepNamespace: "",
  compression: "gzip",
  outputType: "ndjson",
  timestampFormat: "",
  fieldNames: [],
  filter: "",
  mtlsFingerprints: [],
};

const SETTING_LABELS: Readonly<Record<string, string>> = {
  KEEP_NAMESPACE: "keep namespace",
  R2_PREFIX: "R2 prefix",
  COMPRESSION: "compression",
  OUTPUT_TYPE: "output type",
  TIMESTAMP_FORMAT: "timestamp format",
  FIELD_NAMES: "field names",
  FILTER: "filter",
  MTLS_FINGERPRINTS: "mTLS fingerprints",
};

const KEY_PREFIX = "stream:";
const CACHE_MS = 30_000;
const CACHE_LIMIT = 1000;
const MAX_TOKENS = 10;
const BULK_GET_KEYS = 50;
const STREAM_ID = /^[0-9a-f]{16}$/;

const compiled = new Map<string, { expires: number; value: LoadedStream | null }>();
const warnedOpen = new Set<string>();

function randomHex(bytes: number): string {
  return crypto.getRandomValues(new Uint8Array(bytes)).toHex();
}

function asVars(settings: StreamSettings): RawSettings {
  return {
    KEEP_NAMESPACE: settings.keepNamespace,
    R2_PREFIX: settings.prefix,
    COMPRESSION: settings.compression,
    OUTPUT_TYPE: settings.outputType,
    TIMESTAMP_FORMAT: settings.timestampFormat,
    FIELD_NAMES: settings.fieldNames,
    FILTER: settings.filter,
    MTLS_FINGERPRINTS: settings.mtlsFingerprints,
  };
}

export function isStreamId(value: string): boolean {
  return STREAM_ID.test(value);
}

function compileStream(stream: Stream): Config {
  const config = withTokens(
    { ...readSettings(asVars(stream.settings), stream.type), byType: false },
    stream.tokens.map((token) => Uint8Array.fromHex(token.digest).buffer),
  );
  if (config.tokens.length === 0 && config.fingerprints.size === 0 && !warnedOpen.has(stream.id)) {
    warnedOpen.add(stream.id);
    warnUnauthenticated(`stream ${stream.id} has no tokens and no MTLS fingerprints`);
  }
  return config;
}

export async function loadStream(kv: KVNamespace, id: string): Promise<LoadedStream | null> {
  const now = Date.now();
  const cached = compiled.get(id);
  if (cached !== undefined && cached.expires > now) {
    return cached.value;
  }
  const stream = await getStream(kv, id);
  const value = stream === null ? null : { stream, config: compileStream(stream) };
  if (compiled.size >= CACHE_LIMIT) {
    compiled.clear();
  }
  compiled.set(id, { expires: now + CACHE_MS, value });
  return value;
}

export async function listStreams(kv: KVNamespace): Promise<Stream[]> {
  const names: string[] = [];
  let cursor: string | undefined;
  do {
    const page = await kv.list({ prefix: KEY_PREFIX, cursor });
    names.push(...page.keys.map((key) => key.name));
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor !== undefined);
  // One KV read per 50 streams; a bulk get accepts at most 100 keys.
  const reads: Promise<Map<string, Stream | null>>[] = [];
  for (let start = 0; start < names.length; start += BULK_GET_KEYS) {
    reads.push(kv.get<Stream>(names.slice(start, start + BULK_GET_KEYS), "json"));
  }
  return (await Promise.all(reads))
    .flatMap((found) => [...found.values()])
    .filter((stream): stream is Stream => stream !== null)
    .sort((a, b) => a.created.localeCompare(b.created));
}

export function getStream(kv: KVNamespace, id: string): Promise<Stream | null> {
  return kv.get<Stream>(KEY_PREFIX + id, "json");
}

function forget(id: string): void {
  compiled.delete(id);
  warnedOpen.delete(id);
}

export async function saveStream(kv: KVNamespace, stream: Stream): Promise<void> {
  await kv.put(KEY_PREFIX + stream.id, JSON.stringify(stream));
  forget(stream.id);
}

export async function deleteStream(kv: KVNamespace, id: string): Promise<void> {
  await kv.delete(KEY_PREFIX + id);
  forget(id);
}

function parseName(value: unknown): string {
  if (typeof value !== "string" || value.trim() === "" || value.trim().length > 64) {
    throw new InputError("name must be between 1 and 64 characters");
  }
  return value.trim();
}

function comparableName(name: string): string {
  return name.trim().replace(/\s+/g, " ");
}

export async function ensureUniqueName(kv: KVNamespace, stream: Stream): Promise<void> {
  const name = comparableName(stream.name);
  const taken = (await listStreams(kv)).some(
    (other) =>
      other.id !== stream.id && comparableName(other.name).localeCompare(name, "en", { sensitivity: "accent" }) === 0,
  );
  if (taken) {
    throw new InputError(`a stream named "${stream.name}" already exists`, 409);
  }
}

function parseText(value: unknown, field: string): string {
  if (typeof value !== "string") {
    throw new InputError(`${field} must be text`);
  }
  return value.trim();
}

function parseTextList(value: unknown, field: string): string[] {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    throw new InputError(`${field} must be a list of text values`);
  }
  return value.map((item: string) => item.trim()).filter((item) => item !== "");
}

function parseChoice<const T extends string>(value: unknown, field: string, choices: readonly T[]): T {
  const choice = choices.find((item) => item === value);
  if (choice === undefined) {
    throw new InputError(`${field} must be one of ${choices.join(", ")}`);
  }
  return choice;
}

function relabel(error: unknown): InputError {
  return new InputError(
    errorMessage(error).replace(/\b[A-Z][A-Z0-9_]*[A-Z0-9]\b/g, (name) => SETTING_LABELS[name] ?? name),
  );
}

function parseSettings(input: unknown, type: KnownLogType): StreamSettings {
  if (!isRecord(input)) {
    throw new InputError("settings must be an object");
  }
  const settings: StreamSettings = {
    keepNamespace: parseText(input.keepNamespace, "keepNamespace"),
    prefix: parseText(input.prefix, "prefix"),
    compression: parseChoice(input.compression, "compression", ["gzip", "uncompressed"]),
    outputType: parseChoice(input.outputType, "outputType", ["ndjson", "csv"]),
    timestampFormat: parseText(input.timestampFormat, "timestampFormat"),
    fieldNames: parseTextList(input.fieldNames, "fieldNames"),
    filter: parseText(input.filter, "filter"),
    mtlsFingerprints: parseTextList(input.mtlsFingerprints, "mtlsFingerprints"),
  };
  if (type === "dns-request-logs" && settings.keepNamespace !== "") {
    throw new InputError("keep namespace does not apply to DNS request logs, which carry no namespace");
  }
  try {
    readSettings(asVars(settings), type);
  } catch (error) {
    throw relabel(error);
  }
  return settings;
}

export function createStream(input: Record<string, unknown>): Stream {
  const now = new Date().toISOString();
  const id = randomHex(8);
  const type = parseChoice(input.type, "type", KNOWN_LOG_TYPES);
  return {
    id,
    name: parseName(input.name),
    type,
    enabled: true,
    settings: { ...DEFAULT_SETTINGS, prefix: `${id}/${type}` },
    tokens: [],
    created: now,
    updated: now,
  };
}

export function updateStream(stream: Stream, input: Record<string, unknown>): Stream {
  if (input.type !== undefined && input.type !== stream.type) {
    throw new InputError("the log type of a stream cannot change; create another stream instead");
  }
  return {
    ...stream,
    name: input.name === undefined ? stream.name : parseName(input.name),
    enabled: input.enabled === undefined ? stream.enabled : input.enabled === true,
    settings: input.settings === undefined ? stream.settings : parseSettings(input.settings, stream.type),
    updated: new Date().toISOString(),
  };
}

export async function addToken(stream: Stream, value: unknown): Promise<Stream> {
  if (typeof value !== "string" || !/^\S{16,512}$/.test(value)) {
    throw new InputError("token must be 16 to 512 characters without spaces");
  }
  if (stream.tokens.length >= MAX_TOKENS) {
    throw new InputError(`a stream holds at most ${MAX_TOKENS} tokens`);
  }
  const hash = new Uint8Array(await digest(value)).toHex();
  if (stream.tokens.some((token) => token.digest === hash)) {
    throw new InputError("the stream already has this token");
  }
  const now = new Date().toISOString();
  const token: StreamToken = { id: randomHex(4), digest: hash, hint: value.slice(-4), created: now };
  return { ...stream, tokens: [...stream.tokens, token], updated: now };
}

export function removeToken(stream: Stream, tokenId: string): Stream {
  return {
    ...stream,
    tokens: stream.tokens.filter((token) => token.id !== tokenId),
    updated: new Date().toISOString(),
  };
}

export function redact(stream: Stream) {
  return { ...stream, tokens: stream.tokens.map(({ id, hint, created }) => ({ id, hint, created })) };
}
