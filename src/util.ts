export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isBlank(value: unknown): value is undefined | null | "" {
  return value === undefined || value === null || value === "";
}

export function parseJson(text: string, name: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${name} is not valid JSON`);
  }
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function sentence(text: string): string {
  return `${text[0].toUpperCase()}${text.slice(1)}.`;
}

export function perEnv<T>(read: (env: Env) => Promise<T>): (env: Env) => Promise<T> {
  const cache = new WeakMap<Env, Promise<T>>();
  return (env) => {
    let value = cache.get(env);
    if (value === undefined) {
      value = read(env);
      cache.set(env, value);
      value.catch(() => cache.delete(env));
    }
    return value;
  };
}

export function misconfigured(error: unknown, stream: string): Response {
  console.error(JSON.stringify({ message: "invalid configuration", stream, error: errorMessage(error) }));
  return new Response("Worker misconfigured", { status: 500 });
}
