import { expect, spyOn, test } from "bun:test";
import { gunzipSync, gzipSync } from "node:zlib";
import { verifyAccessToken } from "../src/access";
import { certificateProblem, readClientCertificate, tokenMatches } from "../src/auth";
import { peekType, processBatch } from "../src/batch";
import { loadConfig } from "../src/config";
import { FIELD_GROUPS } from "../src/fields";
import { BodyError, MAX_BODY_SIZE, readBody } from "../src/input";
import type { LogType } from "../src/logtype";
import { createStream, updateStream } from "../src/streams";

const baseEnv = {
  XC_LOG_TOKEN: "test-token",
  INGEST_PATH: "",
  KEEP_NAMESPACE: "shop",
  R2_PREFIX: "{type}",
  COMPRESSION: "gzip",
  OUTPUT_TYPE: "ndjson",
  TIMESTAMP_FORMAT: "",
  FIELD_NAMES: [],
  FILTER: "",
  MTLS_FINGERPRINTS: [],
};

function config(overrides: Record<string, unknown> = {}) {
  return loadConfig({ ...baseEnv, ...overrides } as unknown as Env);
}

function gzip(lines: string[]): Uint8Array {
  return new Uint8Array(gzipSync(`${lines.join("\n")}\n`));
}

function text(data: unknown): string {
  return gunzipSync(new Uint8Array(data as ArrayBuffer)).toString();
}

async function status(promise: Promise<unknown>): Promise<number> {
  const error = await promise.catch((reason: unknown) => reason);
  expect(error).toBeInstanceOf(BodyError);
  return (error as BodyError).status;
}

test("stores, filters, and rewrites batches", async () => {
  const samples: [LogType, Record<string, unknown>][] = [
    ["request-logs", { namespace: "shop", vh_type: "HTTP-LOAD-BALANCER" }],
    ["security-events", { namespace: "shop", sec_event_type: "waf_sec_event" }],
    ["audit-logs", { namespace: "shop", rpc: "ves.io.schema.example.API.Replace" }],
    ["dns-request-logs", { dns_zone_name: "example.com", query_type: "A" }],
    ["unknown", { namespace: "shop" }],
  ];
  for (const [type, record] of samples) {
    const body = gzip([JSON.stringify(record), JSON.stringify(record)]);
    expect(await peekType(body)).toBe(type);
    const checked = await processBatch(body, await config(), type);
    expect([checked.verbatim, checked.data === body]).toEqual([true, true]);
    const unchecked = await processBatch(body, await config({ KEEP_NAMESPACE: "" }), type);
    expect(unchecked.counts).toBeNull();
  }
  const signIn = JSON.stringify({ tag: "kube.app.keycloak.keycloak.audit", user: "someone@example.com" });
  const audit = gzip([signIn, JSON.stringify({ namespace: "shop", rpc: "ves.io.schema.API.Get" })]);
  expect(await peekType(audit)).toBe("audit-logs");
  expect((await processBatch(audit, await config(), "audit-logs")).counts).toMatchObject({
    kept: 1,
    otherNamespace: 1,
  });

  const body = gzip([
    '{"namespace":"shop","n":1,"rsp_code":"200"}',
    '{"namespace":"other","n":2}',
    '{"namespace":"other","labels":{"namespace":"shop"}}',
    '{"namespace":"shop",',
    '{"namespace":"shop","n":3,"rsp_code":"503"}',
  ]);
  const filters = {
    "request-logs": { where: { key: "rsp_code", operator: "!eq", value: "503" } },
    "dns-request-logs": { where: { key: "query_type", operator: "in", value: ["A", "AAAA"] } },
  };
  const filtered = await config({ FILTER: JSON.stringify(filters) });
  const batch = await processBatch(body, filtered, "request-logs");
  expect(text(batch.data)).toBe('{"namespace":"shop","n":1,"rsp_code":"200"}\n');
  expect(batch.counts).toEqual({ received: 5, kept: 1, filtered: 1, invalid: 1, otherNamespace: 2 });
  expect((await processBatch(body, filtered, "security-events")).counts).toMatchObject({ kept: 2, filtered: 0 });

  const array = await processBatch(gzip([JSON.stringify([{ namespace: "shop" }])]), await config(), null);
  expect([array.data, array.counts?.invalid]).toEqual([null, 1]);

  const record = { namespace: "shop", ua: '=HYPERLINK("https://example.com")', lat: "-77.0365", path: "@cmd", n: -1 };
  const csv = await processBatch(
    gzip([JSON.stringify(record)]),
    await config({ OUTPUT_TYPE: "csv", FIELD_NAMES: ["ua", "lat", "path", "n"] }),
    null,
  );
  expect(text(csv.data)).toBe(`ua,lat,path,n\n"'=HYPERLINK(""https://example.com"")","-77.0365","'@cmd",-1\n`);

  const chunk = new Uint8Array(1024 * 1024);
  let remaining = MAX_BODY_SIZE / chunk.byteLength + 1;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (remaining-- > 0) {
        controller.enqueue(chunk);
      } else {
        controller.close();
      }
    },
  });
  expect(await status(readBody(new Request("https://logs.example.com/", { method: "POST", body: stream })))).toBe(413);
  const bomb = new Uint8Array(gzipSync(new Uint8Array(MAX_BODY_SIZE + 1)));
  expect(await status(processBatch(bomb, await config(), null))).toBe(413);
  const decompressOnly = await config({ KEEP_NAMESPACE: "", COMPRESSION: "uncompressed" });
  expect(await status(processBatch(bomb, decompressOnly, null))).toBe(413);
});

test("validates settings and authenticates requests", async () => {
  for (const groups of Object.values(FIELD_GROUPS)) {
    const names = groups.flatMap((group) => group.fields.map(([name]) => name));
    expect(new Set(names).size).toBe(names.length);
  }
  const condition = { key: "rsp_code", operator: "geq", value: 400 };
  const requestFilter = (where: unknown) => config({ FILTER: { "request-logs": { where } } });
  await expect(requestFilter({ ...condition, value: "4xx" })).rejects.toThrow("must be a number for geq");
  await expect(requestFilter({ and: [condition], or: [condition] })).rejects.toThrow("exactly one of");
  await expect(requestFilter({ ...condition, vlaue: 400 })).rejects.toThrow('unexpected field "vlaue"');
  await expect(config({ FILTER: { where: condition } })).rejects.toThrow("name the log type of each filter");
  await expect(config({ FILTER: { "access-logs": { where: condition } } })).rejects.toThrow("unknown log type");
  await expect(config({ FILTER: { "dns-request-logs": { where: condition } } })).rejects.toThrow(
    "FILTER.dns-request-logs names fields that DNS request logs do not have: rsp_code",
  );
  await expect(config({ R2_PREFIX: "{kind}/logs" })).rejects.toThrow("placeholders");

  const dns = createStream({ name: "Zones", type: "dns-request-logs" });
  const dnsFilter = (where: unknown) => ({ settings: { ...dns.settings, filter: JSON.stringify({ where }) } });
  expect(() => updateStream(dns, dnsFilter(condition))).toThrow("filter names fields that DNS request logs do not");
  expect(updateStream(dns, dnsFilter({ key: "query_type", operator: "eq", value: "A" })).settings.filter).toContain(
    "query_type",
  );

  if (!("timingSafeEqual" in crypto.subtle)) {
    Object.defineProperty(crypto.subtle, "timingSafeEqual", {
      value: (a: ArrayBuffer, b: ArrayBuffer) => Buffer.from(a).equals(Buffer.from(b)),
    });
  }
  const tokens = (await config({ XC_LOG_TOKEN: "first, second third" })).tokens;
  expect(tokens).toHaveLength(3);
  expect(await tokenMatches("Bearer second", tokens)).toBe(true);
  expect(await tokenMatches("third", tokens)).toBe(true);
  expect(await tokenMatches("Bearer fourth", tokens)).toBe(false);
  expect(await tokenMatches(null, tokens)).toBe(false);

  const warn = spyOn(console, "warn").mockImplementation(() => {});
  const open = { ...baseEnv, XC_LOG_TOKEN: "" } as unknown as Env;
  await loadConfig(open);
  await loadConfig(open);
  await config({ XC_LOG_TOKEN: "", MTLS_FINGERPRINTS: ["ab".repeat(32)] });
  expect(warn).toHaveBeenCalledTimes(1);
  warn.mockRestore();

  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  const publicKey = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const certs = spyOn(globalThis, "fetch").mockImplementation(async () =>
    Response.json({ keys: [{ ...publicKey, kid: "key-1" }] }),
  );
  const encode = (bytes: Uint8Array) => bytes.toBase64({ alphabet: "base64url", omitPadding: true });
  const sign = async (claims: Record<string, unknown>) => {
    const unsigned = [{ alg: "RS256", kid: "key-1" }, claims]
      .map((part) => encode(new TextEncoder().encode(JSON.stringify(part))))
      .join(".");
    const signature = await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      pair.privateKey,
      new TextEncoder().encode(unsigned),
    );
    return `${unsigned}.${encode(new Uint8Array(signature))}`;
  };
  const team = "team.cloudflareaccess.com";
  const claims = { iss: `https://${team}`, aud: ["console"], exp: Date.now() / 1000 + 300 };
  const valid = await sign(claims);
  expect(await verifyAccessToken(valid, team, ["console"])).toBe(true);
  for (const forged of [{ aud: ["other"] }, { exp: Date.now() / 1000 - 600 }, { iss: "https://other.example" }]) {
    expect(await verifyAccessToken(await sign({ ...claims, ...forged }), team, ["console"])).toBe(false);
  }
  expect(await verifyAccessToken(`${valid.slice(0, -6)}AAAAAA`, team, ["console"])).toBe(false);
  expect(certs).toHaveBeenCalledTimes(1);
  certs.mockRestore();

  const pinned = "ab".repeat(32);
  const presented = (overrides: Record<string, string>) =>
    readClientCertificate({
      certPresented: "1",
      certVerified: "SUCCESS",
      certRevoked: "0",
      certFingerprintSHA256: pinned.toUpperCase(),
      certNotAfter: "Jan  1 00:00:00 2030 GMT",
      ...overrides,
    } as unknown as IncomingRequestCfPropertiesTLSClientAuth);
  const pins = new Set([pinned]);
  expect(certificateProblem(presented({}), pins)).toBeNull();
  expect(certificateProblem(null, pins)).toBe("no client certificate");
  expect(certificateProblem(presented({ certRevoked: "1" }), pins)).toBe("client certificate revoked");
  expect(certificateProblem(presented({ certVerified: "FAILED:expired" }), pins)).toContain("not verified");
  expect(certificateProblem(presented({ certFingerprintSHA256: "cd".repeat(32) }), pins)).toContain("not in");
});
