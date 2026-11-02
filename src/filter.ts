import { isBlank, isRecord, parseJson } from "./util";

export type Predicate = (record: Record<string, unknown>) => boolean;

type Scalar = string | number | boolean;
type Test = (text: string) => boolean;

const OPERATORS = [
  "eq",
  "!eq",
  "lt",
  "leq",
  "gt",
  "geq",
  "startsWith",
  "endsWith",
  "!startsWith",
  "!endsWith",
  "contains",
  "!contains",
  "in",
  "!in",
];
const KNOWN_OPERATORS: ReadonlySet<string> = new Set(OPERATORS);
const NODE_FIELDS: Record<string, ReadonlySet<string>> = {
  and: new Set(["and"]),
  or: new Set(["or"]),
  key: new Set(["key", "operator", "value"]),
};

function isScalar(value: unknown): value is Scalar {
  return typeof value === "string" || typeof value === "number" || typeof value === "boolean";
}

function asText(value: unknown): string | null {
  return isScalar(value) ? String(value) : null;
}

function spread(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [value];
}

function readFilter(raw: unknown, name: string): Record<string, unknown> | null {
  if (isBlank(raw)) {
    return null;
  }
  const filter = typeof raw === "string" ? parseJson(raw, name) : raw;
  if (!isRecord(filter) || !("where" in filter)) {
    throw new Error(`${name} must be an object with a "where" key`);
  }
  return filter;
}

export function compileFilter(raw: unknown, name = "FILTER"): Predicate | null {
  const filter = readFilter(raw, name);
  return filter === null ? null : compileNode(filter.where, `${name}.where`);
}

export function filterKeys(raw: unknown): string[] {
  const keys = new Set<string>();
  const visit = (node: unknown): void => {
    if (!isRecord(node)) {
      return;
    }
    if (typeof node.key === "string") {
      keys.add(node.key);
    }
    for (const children of [node.and, node.or]) {
      if (Array.isArray(children)) {
        children.forEach(visit);
      }
    }
  };
  visit(readFilter(raw, "FILTER")?.where);
  return [...keys];
}

function compileNode(node: unknown, path: string): Predicate {
  if (!isRecord(node)) {
    throw new Error(`${path} must be an object`);
  }
  const kinds = Object.keys(NODE_FIELDS).filter((kind) => Object.hasOwn(node, kind));
  if (kinds.length !== 1) {
    throw new Error(`${path} must have exactly one of "and", "or", or "key"`);
  }
  const [kind] = kinds;
  const unexpected = Object.keys(node).find((field) => !NODE_FIELDS[kind].has(field));
  if (unexpected !== undefined) {
    throw new Error(`${path} has an unexpected field ${JSON.stringify(unexpected)}`);
  }
  if (kind === "and") {
    const children = compileList(node.and, `${path}.and`);
    return (record) => children.every((child) => child(record));
  }
  if (kind === "or") {
    const children = compileList(node.or, `${path}.or`);
    return (record) => children.some((child) => child(record));
  }
  return compileCondition(node, path);
}

function compileList(list: unknown, path: string): Predicate[] {
  if (!Array.isArray(list) || list.length === 0) {
    throw new Error(`${path} must be a non-empty list`);
  }
  return list.map((child, index) => compileNode(child, `${path}[${index}]`));
}

function compileCondition({ key, operator, value }: Record<string, unknown>, path: string): Predicate {
  if (typeof key !== "string" || key === "") {
    throw new Error(`${path}.key must be a field name`);
  }
  if (typeof operator !== "string" || !KNOWN_OPERATORS.has(operator)) {
    throw new Error(`${path}.operator must be one of ${OPERATORS.join(", ")}`);
  }
  const negated = operator.startsWith("!");
  const test = compileTest(negated ? operator.slice(1) : operator, value, `${path}.value`, operator);
  const lookup = compileLookup(key);
  const found: Predicate = (record) =>
    lookup(record).some((candidate) => {
      const text = asText(candidate);
      return text !== null && test(text);
    });
  return negated ? (record) => !found(record) : found;
}

function compileTest(operator: string, value: unknown, path: string, name: string): Test {
  if (operator === "in") {
    if (!Array.isArray(value) || !value.every(isScalar)) {
      throw new Error(`${path} must be a list of values for ${name}`);
    }
    const options = new Set(value.map(String));
    return (text) => options.has(text);
  }
  if (!isScalar(value)) {
    throw new Error(`${path} must be a string, number or boolean`);
  }
  const expected = String(value);
  switch (operator) {
    case "eq":
      return (text) => text === expected;
    case "startsWith":
      return (text) => text.startsWith(expected);
    case "endsWith":
      return (text) => text.endsWith(expected);
    case "contains":
      return (text) => text.includes(expected);
    case "lt":
      return compileComparison(value, path, name, (actual, limit) => actual < limit);
    case "leq":
      return compileComparison(value, path, name, (actual, limit) => actual <= limit);
    case "gt":
      return compileComparison(value, path, name, (actual, limit) => actual > limit);
    case "geq":
      return compileComparison(value, path, name, (actual, limit) => actual >= limit);
    default:
      throw new Error(`${name} is not supported`);
  }
}

function numberOf(value: Scalar): number {
  if (typeof value === "boolean" || (typeof value === "string" && value.trim() === "")) {
    return Number.NaN;
  }
  return Number(value);
}

function compileComparison(
  value: Scalar,
  path: string,
  name: string,
  order: (actual: number, limit: number) => boolean,
): Test {
  const limit = numberOf(value);
  if (!Number.isFinite(limit)) {
    throw new Error(`${path} must be a number for ${name}`);
  }
  return (text) => {
    const actual = numberOf(text);
    return Number.isFinite(actual) && order(actual, limit);
  };
}

function compileLookup(key: string): (record: Record<string, unknown>) => unknown[] {
  const parts = key.split(".");
  return (record) => {
    if (Object.hasOwn(record, key)) {
      return spread(record[key]);
    }
    let values: unknown[] = [record];
    for (const part of parts) {
      values = values.flatMap((value) => (isRecord(value) && Object.hasOwn(value, part) ? spread(value[part]) : []));
    }
    return values;
  };
}
