import { isBlank, isRecord } from "./util";

const KEY_TTL_MS = 3_600_000;
const REFETCH_AFTER_MS = 60_000;
const CLOCK_SKEW_S = 60;
const TEAM_DOMAIN = /^[a-z0-9-]+\.cloudflareaccess\.com$/;

interface KeySet {
  fetched: number;
  keys: Promise<Map<string, CryptoKey>>;
}

const keySets = new Map<string, KeySet>();
const decoder = new TextDecoder();
const encoder = new TextEncoder();

export function parseTeamDomain(raw: unknown): string | null {
  if (isBlank(raw)) {
    return null;
  }
  const host =
    typeof raw === "string"
      ? raw
          .trim()
          .toLowerCase()
          .replace(/^https:\/\//, "")
          .replace(/\/+$/, "")
      : "";
  if (!TEAM_DOMAIN.test(host)) {
    throw new Error(`ACCESS_TEAM_DOMAIN must be <team>.cloudflareaccess.com, not ${JSON.stringify(raw)}`);
  }
  return host;
}

async function importKeys(teamDomain: string): Promise<Map<string, CryptoKey>> {
  const response = await fetch(`https://${teamDomain}/cdn-cgi/access/certs`);
  if (!response.ok) {
    throw new Error(`the Access certificates of ${teamDomain} answered ${response.status}`);
  }
  const body: unknown = await response.json();
  const listed = isRecord(body) && Array.isArray(body.keys) ? body.keys : [];
  const keys = new Map<string, CryptoKey>();
  for (const jwk of listed) {
    if (isRecord(jwk) && typeof jwk.kid === "string" && typeof jwk.n === "string" && typeof jwk.e === "string") {
      const key = await crypto.subtle.importKey(
        "jwk",
        { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
      keys.set(jwk.kid, key);
    }
  }
  return keys;
}

async function signingKey(teamDomain: string, kid: string): Promise<CryptoKey | undefined> {
  const now = Date.now();
  let entry = keySets.get(teamDomain);
  if (entry === undefined || now - entry.fetched > KEY_TTL_MS) {
    entry = { fetched: now, keys: importKeys(teamDomain) };
    keySets.set(teamDomain, entry);
  }
  let keys: Map<string, CryptoKey>;
  try {
    keys = await entry.keys;
  } catch (error) {
    if (keySets.get(teamDomain) === entry) {
      keySets.delete(teamDomain);
    }
    throw error;
  }
  if (!keys.has(kid) && now - entry.fetched > REFETCH_AFTER_MS) {
    keySets.delete(teamDomain);
    return signingKey(teamDomain, kid);
  }
  return keys.get(kid);
}

function decodeSegment(text: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(decoder.decode(Uint8Array.fromBase64(text, { alphabet: "base64url" })));
    return isRecord(value) ? value : null;
  } catch {
    return null;
  }
}

export async function verifyAccessToken(
  token: string | null,
  teamDomain: string,
  audiences: readonly string[],
): Promise<boolean> {
  const parts = token?.split(".") ?? [];
  if (parts.length !== 3) {
    return false;
  }
  const [headerText, payloadText, signatureText] = parts;
  const header = decodeSegment(headerText);
  const payload = decodeSegment(payloadText);
  if (header?.alg !== "RS256" || typeof header.kid !== "string" || payload === null) {
    return false;
  }
  const key = await signingKey(teamDomain, header.kid);
  if (key === undefined) {
    return false;
  }
  let signature: Uint8Array;
  try {
    signature = Uint8Array.fromBase64(signatureText, { alphabet: "base64url" });
  } catch {
    return false;
  }
  const signed = encoder.encode(`${headerText}.${payloadText}`);
  if (!(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, signature, signed))) {
    return false;
  }
  const now = Date.now() / 1000;
  const audience = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  return (
    payload.iss === `https://${teamDomain}` &&
    audience.some((value) => typeof value === "string" && audiences.includes(value)) &&
    typeof payload.exp === "number" &&
    payload.exp > now - CLOCK_SKEW_S &&
    !(typeof payload.nbf === "number" && payload.nbf > now + CLOCK_SKEW_S)
  );
}
