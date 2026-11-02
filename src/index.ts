import { handleAdmin } from "./admin";
import { certificateProblem, readClientCertificate, tokenMatches } from "./auth";
import { type Counts, peekType, processBatch } from "./batch";
import { type Config, loadConfig, normalizePath, prefixFor } from "./config";
import { BodyError, readBody } from "./input";
import { LOG_TYPE_NAMES } from "./logtype";
import { objectKey } from "./output";
import { isStreamId, loadStream } from "./streams";
import { errorMessage, misconfigured, sentence } from "./util";

const STREAMS_PATH = "/streams/";

type IncomingRequest = Request<unknown, IncomingRequestCfProperties>;

function logBatch(entry: Record<string, unknown>, counts: Counts | null): void {
  const line = JSON.stringify(entry);
  if (counts !== null && counts.invalid > 0) {
    console.warn(line);
  } else {
    console.log(line);
  }
}

async function ingest(request: IncomingRequest, env: Env, config: Config, stream: string): Promise<Response> {
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: { Allow: "POST" } });
  }
  if (config.tokens.length > 0 && !(await tokenMatches(request.headers.get("Authorization"), config.tokens))) {
    return new Response("Unauthorized", { status: 401, headers: { "WWW-Authenticate": "Bearer" } });
  }

  const certificate = readClientCertificate(request.cf?.tlsClientAuth);
  const problem = certificateProblem(certificate, config.fingerprints);
  if (problem !== null) {
    console.warn(
      JSON.stringify({
        message: "client certificate rejected",
        stream,
        reason: problem,
        fingerprint: certificate?.fingerprint ?? null,
      }),
    );
    return new Response("Forbidden", { status: 403 });
  }

  try {
    const body = await readBody(request);
    const found = config.logType !== null || config.byType || config.filters.size > 0 ? await peekType(body) : null;
    if (config.logType !== null && found !== null && found !== "unknown" && found !== config.logType) {
      const reason = `the stream accepts ${LOG_TYPE_NAMES[config.logType]}, and the batch holds ${LOG_TYPE_NAMES[found]}`;
      console.warn(JSON.stringify({ message: "batch rejected", stream, type: found, reason }));
      return new Response(sentence(reason), { status: 422 });
    }
    const type = config.logType ?? found;
    const { data, verbatim, counts } = await processBatch(body, config, type);
    if (data === null) {
      logBatch({ message: "no records kept", stream, type, ...counts, certificate }, counts);
      return new Response(null, { status: 204 });
    }
    const key = objectKey(prefixFor(config, type, stream), config.extension);
    await env.LOGS.put(key, data, { httpMetadata: { contentType: config.contentType } });
    logBatch(
      { message: "batch stored", stream, type, key, verbatim, bytes: data.byteLength, ...counts, certificate },
      counts,
    );
    return new Response(null, { status: 204 });
  } catch (error) {
    if (error instanceof BodyError) {
      const detail = error.cause === undefined ? {} : { error: errorMessage(error.cause) };
      console.warn(JSON.stringify({ message: error.message, stream, ...detail }));
      return new Response(error.status === 413 ? "Content Too Large" : "Bad Request", { status: error.status });
    }
    console.error(JSON.stringify({ message: "batch failed", stream, error: errorMessage(error) }));
    return new Response("Internal Server Error", { status: 500 });
  }
}

async function ingestStream(request: IncomingRequest, env: Env, kv: KVNamespace, id: string): Promise<Response> {
  if (!isStreamId(id)) {
    return new Response("Not Found", { status: 404 });
  }
  let loaded: Awaited<ReturnType<typeof loadStream>>;
  try {
    loaded = await loadStream(kv, id);
  } catch (error) {
    return misconfigured(error, id);
  }
  if (loaded === null || !loaded.stream.enabled) {
    return new Response("Not Found", { status: 404 });
  }
  return ingest(request, env, loaded.config, id);
}

export default {
  async fetch(request, env, ctx): Promise<Response> {
    const url = new URL(request.url);
    const kv: KVNamespace | undefined = env.STREAMS;
    if (kv !== undefined) {
      if (url.pathname === "/admin" || url.pathname.startsWith("/admin/")) {
        return handleAdmin(request, env, ctx, kv, url);
      }
      if (url.pathname.startsWith(STREAMS_PATH)) {
        return ingestStream(request, env, kv, url.pathname.slice(STREAMS_PATH.length).replace(/\/$/, ""));
      }
    }

    let config: Config;
    try {
      config = await loadConfig(env);
    } catch (error) {
      return misconfigured(error, "default");
    }
    if (config.path !== null && normalizePath(url.pathname) !== config.path) {
      return new Response("Not Found", { status: 404 });
    }
    return ingest(request, env, config, "default");
  },
} satisfies ExportedHandler<Env>;
