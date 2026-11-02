export type OutputType = "ndjson" | "csv";
export type TimestampFormat = "unixnano" | "unix" | "rfc3339" | "rfc3339ms" | "rfc3339ns";
export type Formatter = (record: Record<string, unknown>) => string;

export const TIMESTAMP_FORMATS: readonly TimestampFormat[] = ["unixnano", "unix", "rfc3339", "rfc3339ms", "rfc3339ns"];

const RFC3339 = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;
const FORMULA_START = /^[=+\-@\t\r]/;
const PLAIN_NUMBER = /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/;

class RawNumber {
  constructor(readonly digits: string) {}
}

export function isTimestampFormat(value: unknown): value is TimestampFormat {
  return TIMESTAMP_FORMATS.some((format) => format === value);
}

function convertTimestamp(value: unknown, format: TimestampFormat): unknown {
  if (typeof value !== "string") {
    return value;
  }
  const match = RFC3339.exec(value);
  if (match === null) {
    return value;
  }
  const [, seconds, fraction = "", zone] = match;
  const milliseconds = Date.parse(`${seconds}${zone}`);
  if (Number.isNaN(milliseconds)) {
    return value;
  }
  const nanos = fraction.padEnd(9, "0");
  const base = new Date(milliseconds).toISOString().slice(0, 19);
  switch (format) {
    case "unix":
      return milliseconds / 1000;
    case "unixnano":
      return new RawNumber(String(BigInt(milliseconds / 1000) * 1_000_000_000n + BigInt(nanos)));
    case "rfc3339":
      return `${base}Z`;
    case "rfc3339ms":
      return `${base}.${nanos.slice(0, 3)}Z`;
    case "rfc3339ns":
      return `${base}.${nanos}Z`;
  }
}

function field(record: Record<string, unknown>, name: string): unknown {
  return Object.hasOwn(record, name) ? record[name] : null;
}

function jsonValue(value: unknown): string {
  return value instanceof RawNumber ? value.digits : (JSON.stringify(value) ?? "null");
}

function quote(text: string): string {
  return `"${text.replaceAll('"', '""')}"`;
}

function neutralizeFormula(text: string): string {
  return FORMULA_START.test(text) && !PLAIN_NUMBER.test(text) ? `'${text}` : text;
}

function csvCell(value: unknown): string {
  if (value === null || value === undefined) {
    return "";
  }
  if (value instanceof RawNumber) {
    return value.digits;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  return quote(neutralizeFormula(typeof value === "string" ? value : JSON.stringify(value)));
}

export function csvHeader(fieldNames: readonly string[]): string {
  return fieldNames.map((name) => (/[",\r\n]/.test(name) ? quote(name) : name)).join(",");
}

export function createFormatter(
  outputType: OutputType,
  fieldNames: readonly string[],
  timestampFormat: TimestampFormat | null,
): Formatter | null {
  const convert =
    timestampFormat === null ? (value: unknown) => value : (value: unknown) => convertTimestamp(value, timestampFormat);

  if (outputType === "csv") {
    return (record) => fieldNames.map((name) => csvCell(convert(field(record, name)))).join(",");
  }
  if (fieldNames.length > 0) {
    const columns = fieldNames.map((name) => ({ name, key: `${JSON.stringify(name)}:` }));
    return (record) => {
      const pairs = columns.map(({ name, key }) => key + jsonValue(convert(field(record, name))));
      return `{${pairs.join(",")}}`;
    };
  }
  if (timestampFormat !== null) {
    return (record) => {
      const pairs = Object.entries(record).map(
        ([name, value]) => `${JSON.stringify(name)}:${jsonValue(convert(value))}`,
      );
      return `{${pairs.join(",")}}`;
    };
  }
  return null;
}
