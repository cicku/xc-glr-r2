import type { Config } from "./config";
import type { Predicate } from "./filter";
import { isGzip, readLines, transcode } from "./input";
import { inNamespace, type LogType, logTypeOf } from "./logtype";
import { BatchWriter } from "./output";
import { isRecord } from "./util";

const NAMESPACE_KEY = '"namespace"';
const PEEK_LINES = 100;

export interface Counts {
  received: number;
  kept: number;
  filtered: number;
  invalid: number;
  otherNamespace: number;
}

export interface Batch {
  data: ArrayBuffer | Uint8Array | null;
  verbatim: boolean;
  counts: Counts | null;
}

class Selection {
  received = 0;
  kept = 0;
  filtered = 0;
  invalid = 0;
  otherNamespace = 0;
  verbatim = true;
  readonly #config: Config;
  readonly #filter: Predicate | null;
  readonly #needle: string | null;

  constructor(config: Config, filter: Predicate | null) {
    this.#config = config;
    this.#filter = filter;
    this.#needle = config.namespace === null ? null : JSON.stringify(config.namespace);
  }

  counts(): Counts {
    return {
      received: this.received,
      kept: this.kept,
      filtered: this.filtered,
      invalid: this.invalid,
      otherNamespace: this.otherNamespace,
    };
  }

  select(raw: string): string | null {
    let line = raw;
    if (line.endsWith("\r")) {
      line = line.slice(0, -1);
      this.verbatim = false;
    }
    if (line.trim() === "") {
      this.verbatim = false;
      return null;
    }
    this.received++;
    const record = this.#parse(line);
    if (record === null) {
      this.verbatim = false;
      return null;
    }
    if (this.#filter !== null && !this.#filter(record)) {
      this.filtered++;
      this.verbatim = false;
      return null;
    }
    this.kept++;
    return this.#config.format === null ? line : this.#config.format(record);
  }

  #parse(line: string): Record<string, unknown> | null {
    if (this.#needle !== null && !line.includes(this.#needle) && line.includes(NAMESPACE_KEY)) {
      this.otherNamespace++;
      return null;
    }
    let record: unknown;
    try {
      record = JSON.parse(line);
    } catch {
      this.invalid++;
      return null;
    }
    if (!isRecord(record)) {
      this.invalid++;
      return null;
    }
    const { namespace } = this.#config;
    if (namespace !== null && !inNamespace(record, namespace)) {
      this.otherNamespace++;
      return null;
    }
    return record;
  }
}

async function selectVerbatim(body: Uint8Array, config: Config, filter: Predicate | null): Promise<Selection | null> {
  const selection = new Selection(config, filter);
  for await (const lines of readLines(body)) {
    for (const line of lines) {
      selection.select(line);
      if (!selection.verbatim) {
        return null;
      }
    }
  }
  return selection;
}

async function rewrite(body: Uint8Array, config: Config, filter: Predicate | null): Promise<Batch> {
  const selection = new Selection(config, filter);
  let writer: BatchWriter | null = null;
  try {
    for await (const lines of readLines(body)) {
      const rows: string[] = [];
      for (const line of lines) {
        const row = selection.select(line);
        if (row !== null) {
          rows.push(row);
        }
      }
      if (rows.length === 0) {
        continue;
      }
      if (writer === null) {
        writer = new BatchWriter(config.gzip);
        if (config.header !== null) {
          rows.unshift(config.header);
        }
      }
      await writer.write(rows);
    }
    const data = writer === null ? null : await writer.close();
    return { data, verbatim: false, counts: selection.counts() };
  } catch (error) {
    await writer?.abort(error);
    throw error;
  }
}

export async function peekType(body: Uint8Array): Promise<LogType> {
  let budget = PEEK_LINES;
  try {
    for await (const lines of readLines(body)) {
      for (const line of lines) {
        if (line.trim() === "") {
          continue;
        }
        const record: unknown = JSON.parse(line);
        const type = isRecord(record) ? logTypeOf(record) : "unknown";
        if (type !== "unknown" || --budget === 0) {
          return type;
        }
      }
    }
  } catch {
    return "unknown";
  }
  return "unknown";
}

export async function processBatch(body: Uint8Array, config: Config, type: LogType | null): Promise<Batch> {
  const filter = type === null ? null : (config.filters.get(type) ?? null);
  const sameCompression = isGzip(body) === config.gzip;
  if (config.namespace === null && filter === null && config.format === null) {
    if (body.byteLength === 0) {
      return { data: null, verbatim: true, counts: null };
    }
    return sameCompression
      ? { data: body, verbatim: true, counts: null }
      : { data: await transcode(body, config.gzip), verbatim: false, counts: null };
  }
  if (config.format === null && sameCompression) {
    const selection = await selectVerbatim(body, config, filter);
    if (selection !== null) {
      const counts = selection.counts();
      return { data: counts.kept > 0 ? body : null, verbatim: true, counts };
    }
  }
  return rewrite(body, config, filter);
}
