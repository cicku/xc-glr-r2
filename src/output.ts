const encoder = new TextEncoder();
const FLUSH_SIZE = 1 << 20;

export class BatchWriter {
  readonly #writer: WritableStreamDefaultWriter<Uint8Array>;
  readonly #bytes: Promise<ArrayBuffer>;
  #lines: string[] = [];
  #size = 0;

  constructor(gzip: boolean) {
    const { readable, writable }: ReadableWritablePair<Uint8Array, Uint8Array> = gzip
      ? new CompressionStream("gzip")
      : new TransformStream<Uint8Array, Uint8Array>();
    this.#writer = writable.getWriter();
    this.#bytes = new Response(readable).arrayBuffer();
    this.#bytes.catch(() => {});
  }

  async write(lines: readonly string[]): Promise<void> {
    for (const line of lines) {
      this.#lines.push(line);
      this.#size += line.length + 1;
    }
    if (this.#size >= FLUSH_SIZE) {
      await this.#flush();
    }
  }

  async close(): Promise<ArrayBuffer> {
    await this.#flush();
    await this.#writer.close();
    return this.#bytes;
  }

  async abort(reason: unknown): Promise<void> {
    this.#lines = [];
    this.#size = 0;
    await this.#writer.abort(reason).catch(() => {});
  }

  async #flush(): Promise<void> {
    if (this.#lines.length === 0) {
      return;
    }
    const text = `${this.#lines.join("\n")}\n`;
    this.#lines = [];
    this.#size = 0;
    await this.#writer.write(encoder.encode(text));
  }
}

export function objectKey(prefix: string, extension: string): string {
  const now = new Date().toISOString();
  const name = `${now.slice(0, 10)}/${now.slice(11, 13)}/${now.replace(/[:.]/g, "")}-${crypto.randomUUID()}${extension}`;
  return prefix === "" ? name : `${prefix}/${name}`;
}
