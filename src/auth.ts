type TlsClientAuth = IncomingRequestCfPropertiesTLSClientAuth | IncomingRequestCfPropertiesTLSClientAuthPlaceholder;

export interface ClientCertificate {
  fingerprint: string;
  verified: string;
  revoked: boolean;
  notAfter: string;
}

const encoder = new TextEncoder();

export function digest(text: string): Promise<ArrayBuffer> {
  return crypto.subtle.digest("SHA-256", encoder.encode(text));
}

export async function tokenMatches(header: string | null, tokens: readonly ArrayBuffer[]): Promise<boolean> {
  const actual = await digest(header?.replace(/^Bearer\s+/i, "") ?? "");
  let matched = false;
  for (const expected of tokens) {
    matched = crypto.subtle.timingSafeEqual(actual, expected) || matched;
  }
  return matched;
}

export function normalizeFingerprint(value: string): string {
  return value.replace(/[^0-9a-f]/gi, "").toLowerCase();
}

export function readClientCertificate(auth: TlsClientAuth | undefined): ClientCertificate | null {
  if (auth?.certPresented !== "1") {
    return null;
  }
  return {
    fingerprint: normalizeFingerprint(auth.certFingerprintSHA256),
    verified: auth.certVerified,
    revoked: auth.certRevoked === "1",
    notAfter: auth.certNotAfter,
  };
}

export function certificateProblem(certificate: ClientCertificate | null, pinned: ReadonlySet<string>): string | null {
  if (pinned.size === 0) {
    return null;
  }
  if (certificate === null) {
    return "no client certificate";
  }
  if (certificate.verified !== "SUCCESS") {
    return `client certificate not verified (${certificate.verified})`;
  }
  if (certificate.revoked) {
    return "client certificate revoked";
  }
  if (!pinned.has(certificate.fingerprint)) {
    return "client certificate not in MTLS_FINGERPRINTS";
  }
  return null;
}
