export const MAX_BODY_SIZE = 32 * 1024 * 1024;

export class BodyError extends Error {
  readonly status: 400 | 413;

  constructor(message: string, status: 400 | 413, options?: ErrorOptions) {
    super(message, options);
    this.status = status;
  }
}

function tooLarge(): BodyError {
  return new BodyError("request body too large", 413);
}

function asBodyError(error: unknown, message: string): BodyError {
  return error instanceof BodyError ? error : new BodyError(message, 400, { cause: error });
}

export function isGzip(body: Uint8Array): boolean {
  return body[0] === 0x1f && body[1] === 0x8b;
}

function contentOf(body: Uint8Array): ReadableStream<Uint8Array> {
  const source = new Blob([body]).stream();
  return isGzip(body) ? source.pipeThrough(new DecompressionStream("gzip")) : source;
}

async function* limited(stream: ReadableStream<Uint8Array>): AsyncGenerator<Uint8Array> {
  let size = 0;
  for await (const chunk of stream) {
    size += chunk.byteLength;
    if (size > MAX_BODY_SIZE) {
      throw tooLarge();
    }
    yield chunk;
  }
}

async function readLimited(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  for await (const chunk of limited(stream)) {
    chunks.push(chunk);
  }
  return new Uint8Array(await new Blob(chunks).arrayBuffer());
}

export async function readBody(request: Request): Promise<Uint8Array> {
  const declared = request.headers.get("Content-Length");
  if (declared !== null && Number(declared) > MAX_BODY_SIZE) {
    throw tooLarge();
  }
  try {
    if (declared !== null || request.body === null) {
      return new Uint8Array(await request.arrayBuffer());
    }
    return await readLimited(request.body);
  } catch (error) {
    throw asBodyError(error, "request body could not be read");
  }
}

export async function transcode(body: Uint8Array, toGzip: boolean): Promise<ArrayBuffer | Uint8Array> {
  try {
    if (toGzip) {
      return await new Response(new Blob([body]).stream().pipeThrough(new CompressionStream("gzip"))).arrayBuffer();
    }
    return await readLimited(contentOf(body));
  } catch (error) {
    throw asBodyError(error, "request body could not be decoded");
  }
}

export async function* readLines(body: Uint8Array): AsyncGenerator<string[]> {
  const decoder = new TextDecoder();
  let partial: string[] = [];
  try {
    for await (const chunk of limited(contentOf(body))) {
      const lines = decoder.decode(chunk, { stream: true }).split("\n");
      if (lines.length === 1) {
        partial.push(lines[0]);
        continue;
      }
      lines[0] = partial.join("") + lines[0];
      partial = [lines.pop() ?? ""];
      yield lines;
    }
    partial.push(decoder.decode());
  } catch (error) {
    throw asBodyError(error, "request body could not be decoded");
  }
  const last = partial.join("");
  if (last !== "") {
    yield [last];
  }
}
