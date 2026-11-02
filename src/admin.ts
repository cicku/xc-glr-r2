import { parseTeamDomain, verifyAccessToken } from "./access";
import page from "./admin.html";
import { digest, tokenMatches } from "./auth";
import { parseList } from "./config";
import { FIELD_GROUPS } from "./fields";
import { LOG_TYPE_NAMES } from "./logtype";
import {
  addToken,
  createStream,
  deleteStream,
  ensureUniqueName,
  getStream,
  InputError,
  isStreamId,
  listStreams,
  redact,
  removeToken,
  saveStream,
  updateStream,
} from "./streams";
import { errorMessage, isRecord, misconfigured, perEnv, sentence } from "./util";

interface AdminGuard {
  token: ArrayBuffer | null;
  audiences: readonly string[];
  teamDomain: string | null;
}

const PAGE_HEADERS: HeadersInit = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  "Content-Security-Policy":
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
};

const PAGE_DATA = JSON.stringify({ logTypes: LOG_TYPE_NAMES, fieldGroups: FIELD_GROUPS }).replaceAll("<", "\\u003c");
const PAGE = page.replace('"{{pageData}}"', () => PAGE_DATA);

const loadGuard = perEnv(readGuard);

async function readGuard(env: Env): Promise<AdminGuard | null> {
  const audiences = parseList(env.ACCESS_AUD, "ACCESS_AUD");
  const teamDomain = parseTeamDomain(env.ACCESS_TEAM_DOMAIN);
  if (teamDomain !== null && audiences.length === 0) {
    throw new Error("ACCESS_TEAM_DOMAIN needs ACCESS_AUD");
  }
  const token = typeof env.ADMIN_TOKEN === "string" && env.ADMIN_TOKEN !== "" ? await digest(env.ADMIN_TOKEN) : null;
  return token === null && audiences.length === 0 ? null : { token, audiences, teamDomain };
}

async function accessRefusal(request: Request, ctx: ExecutionContext, guard: AdminGuard): Promise<string | null> {
  const audience = ctx.access?.aud;
  if (audience !== undefined && guard.audiences.includes(audience)) {
    return null;
  }
  const assertion = request.headers.get("Cf-Access-Jwt-Assertion");
  if (guard.teamDomain !== null && assertion !== null) {
    try {
      if (await verifyAccessToken(assertion, guard.teamDomain, guard.audiences)) {
        return null;
      }
    } catch (error) {
      console.error(JSON.stringify({ message: "Access keys unavailable", error: errorMessage(error) }));
      return "the Cloudflare Access signing keys could not be loaded";
    }
    return "the Cloudflare Access token of this request is not valid for this console";
  }
  return audience === undefined
    ? "Cloudflare Access did not authenticate this request"
    : "the Access application of this request is not listed in ACCESS_AUD";
}

function reply(body: unknown, status = 200): Response {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}

function sentFromAnotherSite(request: Request): boolean {
  const site = request.headers.get("Sec-Fetch-Site");
  return site !== null && site !== "same-origin";
}

function sendsJson(request: Request): boolean {
  return request.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() === "application/json";
}

async function jsonBody(request: Request): Promise<Record<string, unknown>> {
  const body: unknown = await request.json().catch(() => {
    throw new InputError("the request body must be JSON");
  });
  if (!isRecord(body)) {
    throw new InputError("the request body must be a JSON object");
  }
  return body;
}

async function streamsApi(request: Request, kv: KVNamespace, parts: readonly string[]): Promise<Response> {
  const [id, child, tokenId, ...rest] = parts;
  if (id === undefined) {
    switch (request.method) {
      case "GET":
        return reply((await listStreams(kv)).map(redact));
      case "POST": {
        const stream = createStream(await jsonBody(request));
        await ensureUniqueName(kv, stream);
        await saveStream(kv, stream);
        return reply(redact(stream), 201);
      }
      default:
        return reply({ error: "method not allowed" }, 405);
    }
  }

  const stream = isStreamId(id) ? await getStream(kv, id) : null;
  if (stream === null) {
    return reply({ error: "stream not found" }, 404);
  }
  if (child === undefined) {
    switch (request.method) {
      case "GET":
        return reply(redact(stream));
      case "PUT": {
        const updated = updateStream(stream, await jsonBody(request));
        if (updated.name !== stream.name) {
          await ensureUniqueName(kv, updated);
        }
        await saveStream(kv, updated);
        return reply(redact(updated));
      }
      case "DELETE":
        await deleteStream(kv, stream.id);
        return new Response(null, { status: 204 });
      default:
        return reply({ error: "method not allowed" }, 405);
    }
  }
  if (child !== "tokens" || rest.length > 0) {
    return reply({ error: "not found" }, 404);
  }
  if (tokenId === undefined && request.method === "POST") {
    const updated = await addToken(stream, (await jsonBody(request)).token);
    await saveStream(kv, updated);
    return reply(redact(updated), 201);
  }
  if (tokenId !== undefined && request.method === "DELETE") {
    if (!stream.tokens.some((token) => token.id === tokenId)) {
      return reply({ error: "token not found" }, 404);
    }
    const updated = removeToken(stream, tokenId);
    await saveStream(kv, updated);
    return reply(redact(updated));
  }
  return reply({ error: "method not allowed" }, 405);
}

export async function handleAdmin(
  request: Request,
  env: Env,
  ctx: ExecutionContext,
  kv: KVNamespace,
  url: URL,
): Promise<Response> {
  let guard: AdminGuard | null;
  try {
    guard = await loadGuard(env);
  } catch (error) {
    return misconfigured(error, "admin");
  }
  const isPage = url.pathname === "/admin" || url.pathname === "/admin/";
  const [resource, ...parts] = url.pathname
    .slice("/admin/".length)
    .split("/")
    .filter((part) => part !== "");
  if (guard === null || (!isPage && resource !== "streams")) {
    return new Response("Not Found", { status: 404 });
  }

  const reason = guard.audiences.length > 0 ? await accessRefusal(request, ctx, guard) : null;
  if (reason !== null) {
    console.warn(
      JSON.stringify({
        message: "admin request refused",
        reason,
        audience: ctx.access?.aud ?? null,
        assertion: request.headers.has("Cf-Access-Jwt-Assertion"),
      }),
    );
    return isPage
      ? new Response(`This console requires Cloudflare Access. ${sentence(reason)}`, { status: 403 })
      : reply({ error: reason }, 403);
  }
  if (isPage) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
    }
    return new Response(PAGE, { headers: PAGE_HEADERS });
  }

  if (sentFromAnotherSite(request)) {
    return reply({ error: "requests from other sites are not accepted" }, 403);
  }
  if ((request.method === "POST" || request.method === "PUT") && !sendsJson(request)) {
    return reply({ error: "the request body must be sent as application/json" }, 415);
  }
  if (guard.token !== null && !(await tokenMatches(request.headers.get("Authorization"), [guard.token]))) {
    return reply({ error: "the admin token was not accepted" }, 401);
  }

  try {
    return await streamsApi(request, kv, parts);
  } catch (error) {
    if (error instanceof InputError) {
      return reply({ error: error.message }, error.status);
    }
    console.error(JSON.stringify({ message: "admin request failed", error: errorMessage(error) }));
    return reply({ error: "the request failed" }, 500);
  }
}
