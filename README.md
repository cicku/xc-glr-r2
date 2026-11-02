# xc-glr-r2

A Cloudflare Worker that receives logs from F5 Distributed Cloud (XC) Global Log Receivers and stores each batch as an object in Cloudflare R2. It accepts request logs, security events, audit logs, and DNS request logs, and sorts each batch by log type.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/cicku/xc-glr-r2)

## Requirements

- Bun 1.4 or later.
- A Cloudflare account on the Workers Paid plan, with R2 enabled.
- Workers KV for the admin console.
- A real domain name. The template turns off `workers.dev` (client certificates do not work on `workers.dev` hostnames)
- Cloudflare Access, to protect the admin console without a token.
- An F5 XC tenant with access to Shared Configuration.

## Setup

The Deploy to Cloudflare button copies this repository to your GitHub or GitLab account, creates the R2 bucket and the KV namespace, asks for the secrets and variables, and deploys with Workers Builds. Generate each token with `openssl rand -hex 32`, and add a Custom Domain under the Worker's Settings > Domains & Routes.

To deploy from a local copy, copy `wrangler.example.jsonc` to `wrangler.production.jsonc`, which Git ignores, and fill in the hostname, bucket, KV namespace ID, and Access settings. Then deploy and store the secrets. `ADMIN_TOKEN` is optional when Cloudflare Access protects the console. **Until `XC_LOG_TOKEN` exists, the Worker accepts requests without a token.**

```sh
bun install
bunx wrangler deploy -c wrangler.production.jsonc
bunx wrangler secret put XC_LOG_TOKEN -c wrangler.production.jsonc
bunx wrangler secret put ADMIN_TOKEN -c wrangler.production.jsonc
```

## Configuration

| Name | Default | Description |
| --- | --- | --- |
| `XC_LOG_TOKEN` | Secret | Tokens that XC sends in `Authorization`, separated by commas or spaces, with or without `Bearer`. |
| `ADMIN_TOKEN` | Secret | Token for the admin console. Without it and without `ACCESS_AUD`, `/admin` answers `404`. |
| `ACCESS_AUD` | Empty | AUD tags of the Access applications that protect `/admin`. |
| `ACCESS_TEAM_DOMAIN` | Empty | Access team domain, such as `example.cloudflareaccess.com`. Required for a self-hosted Access application. |
| `INGEST_PATH` | Empty | The only path that accepts batches, apart from `/admin` and `/streams/`. |
| `KEEP_NAMESPACE` | Empty | Discards records whose `namespace` differs or is missing. DNS request logs carry none and are kept. |
| `R2_PREFIX` | `{type}` | Key prefix. `{type}` becomes the log type and `{stream}` the stream ID, or `default`. |
| `COMPRESSION` | `gzip` | `gzip` or `uncompressed`. |
| `OUTPUT_TYPE` | `ndjson` | `ndjson` or `csv`. CSV needs `FIELD_NAMES` and escapes values that start a spreadsheet formula. |
| `TIMESTAMP_FORMAT` | Empty | `unixnano`, `unix`, `rfc3339`, `rfc3339ms`, or `rfc3339ns` for top-level RFC 3339 values, in UTC. |
| `FIELD_NAMES` | Empty | Top-level fields to keep, in order. A missing field is written as `null` or an empty cell. |
| `FILTER` | Empty | Logpush-style filters keyed by log type. |
| `MTLS_FINGERPRINTS` | Empty | SHA-256 fingerprints of the accepted client certificates. |

Without options and checks, the body is stored exactly as XC sent it. An invalid value makes the Worker answer `500` and log `invalid configuration`.

### Filters

```json
{
  "request-logs": { "where": { "and": [
    { "key": "rsp_code", "operator": "geq", "value": 400 },
    { "key": "policy_hits.policy_hits.result", "operator": "eq", "value": "deny" }
  ] } },
  "dns-request-logs": { "where": { "key": "query_type", "operator": "in", "value": ["A", "AAAA"] } }
}
```

Operators are `eq`, `lt`, `leq`, `gt`, `geq`, `startsWith`, `endsWith`, `contains`, `in`, and the negations `!eq`, `!startsWith`, `!endsWith`, `!contains`, and `!in`; `and` and `or` nest. Values are compared as text, and `lt` to `geq` as numbers. A dotted key descends into nested objects and lists, and a condition matches when any value found matches. A filter may only name the fields of its log type, listed in `src/fields.ts`.

## Log types

The log type of a batch comes from the first record that carries `vh_type` (`request-logs`), `sec_event_type` (`security-events`), `rpc` or a `tag` ending in `audit` (`audit-logs`), or `dns_zone_name` (`dns-request-logs`), and is `unknown` otherwise. XC exports one log type per receiver; several receivers can share the URL and list their tokens in `XC_LOG_TOKEN`.

## Admin console and streams

A stream gives one receiver its own URL, `https://<hostname>/streams/<ID>`, with its own tokens and settings. Manage streams at `/admin`. The log type of a stream is fixed; a batch of another type receives `422`. A change applies within two minutes. A paused or deleted stream answers `404`, and its objects remain in R2. The console stores only SHA-256 hashes of tokens.

To protect the console with Cloudflare Access, add a self-hosted application for `logs.example.com/admin`, keep `/streams` outside it, and set `ACCESS_AUD` and `ACCESS_TEAM_DOMAIN`. The Worker verifies the signed `Cf-Access-Jwt-Assertion` token, or `ctx.access` when Access protects the Worker itself. With both Access and `ADMIN_TOKEN` set, the console requires both.

## Stored objects

Keys follow `<R2_PREFIX>/<YYYY-MM-DD>/<HH>/<timestamp>-<UUID>.ndjson.gz` in UTC, with `.csv` for CSV and no `.gz` when uncompressed:

```sh
bunx wrangler r2 object get "<bucket>/request-logs/2026-01-15/09/2026-01-15T093012345Z-3f2b8c1e.ndjson.gz" --remote --pipe | gzip -dc | head
```

## Client certificates

1. Serve the Worker on your own hostname, as a Custom Domain or on a path such as `https://logs.example.com/ingest-7f3c9a` through a zone route with `INGEST_PATH`. **The token and the client certificate remain the actual protection.**
2. Under SSL/TLS > Client Certificates, create a certificate and add the hostname under Hosts.
3. Add a WAF custom rule with the action Block, excluding `/admin` and `/cdn-cgi/access/` when Access protects the console:
   `(http.host eq "logs.example.com" and (not cf.tls_client_auth.cert_verified or cf.tls_client_auth.cert_revoked))`
4. Add the output of `openssl x509 -in client.pem -noout -fingerprint -sha256` to `MTLS_FINGERPRINTS`, deploy, and enable mTLS in the XC receiver.

## XC receiver

Create an HTTP receiver in Shared Configuration > Manage > Global Log Receiver with the Worker or stream URL, a token from `XC_LOG_TOKEN` or the stream, TLS with no CA, and mTLS when client certificates are in use. Keep the XC batch defaults. XC retries a batch after `429` and `5xx`, and discards it after other `4xx`: `400` for an unreadable body, `401` for a wrong token, `403` for a rejected certificate, `404` for an unknown path or stream, `413` above 32 MiB after decompression, and `422` for the wrong log type.

## Logs

`wrangler.jsonc` keeps Workers Logs for every request, traces for 1% of requests, and real-time Issues. Each `POST` with a valid token logs one JSON line, such as `batch stored` with `stream`, `type`, `key`, `bytes`, and the counts `received`, `kept`, `filtered`, `invalid`, and `otherNamespace`. Follow deliveries with `bunx wrangler tail --format pretty`.

## Development

`bun run dev` runs the Worker with local R2 and KV, `bun test` runs the tests, and `bun run check` type-checks, lints, tests, and bundles. `.dev.vars` holds the local secrets; run `bunx wrangler dev --var 'MTLS_FINGERPRINTS:[]'` when fingerprints are set. Update the version in `src/admin.html` with `version` in `package.json` for each release.
