import { canonical } from "./skill-review";

export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
export interface LegacyWitness { pointer: string; equals: JsonValue }
export type WitnessPredicate = { op: "equals"; pointer: string; value: JsonValue } | { op: "exists"; pointer: string };
export interface PredicateWitness { schemaVersion: 1; all: WitnessPredicate[] }
export type WitnessSpec = LegacyWitness | PredicateWitness;

export class WitnessError extends Error {
  constructor(message: string) { super(message); this.name = "WitnessError"; }
}

const MAX_BYTES = 65536;
const MAX_NODES = 8192;
const MAX_DEPTH = 32;
const MAX_POINTER_LENGTH = 512;
interface Budget { bytes: number; nodes: number; active: Set<object> }
function budget(): Budget { return { bytes: 0, nodes: 0, active: new Set() }; }
function charge(state: Budget, bytes: number): void {
  state.bytes += bytes;
  if (state.bytes > MAX_BYTES) throw new WitnessError("Witness JSON exceeds the 64 KiB limit");
}
function container(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new WitnessError(`${label} must be a plain object`);
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) throw new WitnessError(`${label} must be plain JSON data`);
  if (Object.getOwnPropertySymbols(value).length) throw new WitnessError(`${label} cannot contain symbol properties`);
  return value as Record<string, unknown>;
}
function member(object: object, key: string): { found: boolean; value?: unknown } {
  const descriptor = Object.getOwnPropertyDescriptor(object, key);
  if (!descriptor) return { found: false };
  if (!Object.hasOwn(descriptor, "value") || !descriptor.enumerable) throw new WitnessError("Witness data cannot contain accessors or hidden properties");
  return { found: true, value: descriptor.value };
}
function fields(value: unknown, allowed: string[], label: string): Record<string, unknown> {
  const object = container(value, label);
  const keys = Object.getOwnPropertyNames(object);
  if (keys.length !== allowed.length || keys.some(key => !allowed.includes(key))) throw new WitnessError(`${label} has missing, mixed or unsupported fields`);
  // Read only own data descriptors; a configuration getter must never execute.
  const result: Record<string, unknown> = {};
  for (const key of allowed) {
    const entry = member(object, key);
    if (!entry.found) throw new WitnessError(`${label} is missing ${key}`);
    Object.defineProperty(result, key, { value: entry.value, enumerable: true });
  }
  return result;
}

function pointerText(value: unknown): string {
  if (typeof value !== "string" || !value.startsWith("/") || value.length > MAX_POINTER_LENGTH) throw new WitnessError("Witness pointer must be a nonempty JSON pointer of at most 512 characters");
  for (let index = 0; index < value.length; index++) if (value[index] === "~") {
    index++;
    if (value[index] !== "0" && value[index] !== "1") throw new WitnessError("Invalid JSON pointer escape");
  }
  return value;
}

/** Clone bounded plain JSON while retaining insertion order for legacy hashes. */
function copyJson(value: unknown, state: Budget, depth = 0): JsonValue {
  if (++state.nodes > MAX_NODES || depth > MAX_DEPTH) throw new WitnessError("Witness JSON exceeds its node/depth limit");
  if (value === null || typeof value === "boolean") { charge(state, value === null ? 4 : value ? 4 : 5); return value; }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new WitnessError("Witness numbers must be finite JSON numbers");
    charge(state, String(value).length); return value;
  }
  if (typeof value === "string") {
    if (value.length > MAX_BYTES) throw new WitnessError("Witness JSON exceeds the 64 KiB limit");
    charge(state, Buffer.byteLength(JSON.stringify(value))); return value;
  }
  if (!value || typeof value !== "object") throw new WitnessError("Witness values must be JSON data");
  if (state.active.has(value)) throw new WitnessError("Witness JSON cannot contain cycles");
  if (Object.getOwnPropertySymbols(value).length) throw new WitnessError("Witness JSON cannot contain symbol properties");
  state.active.add(value);
  try {
    if (Array.isArray(value)) {
      if (value.length > MAX_NODES || Object.getOwnPropertyNames(value).length !== value.length + 1) throw new WitnessError("Witness arrays must be bounded dense JSON arrays");
      charge(state, 2 + Math.max(0, value.length - 1));
      return Array.from({ length: value.length }, (_, index) => {
        const entry = member(value, String(index));
        if (!entry.found) throw new WitnessError("Witness arrays cannot contain holes");
        return copyJson(entry.value, state, depth + 1);
      });
    }
    const object = container(value, "Witness value");
    const keys = Object.getOwnPropertyNames(object);
    if (keys.length > MAX_NODES) throw new WitnessError("Witness JSON exceeds its node limit");
    charge(state, 2 + Math.max(0, keys.length - 1));
    const result: { [key: string]: JsonValue } = {};
    for (const key of keys) {
      const entry = member(object, key);
      charge(state, Buffer.byteLength(JSON.stringify(key)) + 1);
      Object.defineProperty(result, key, { value: copyJson(entry.value, state, depth + 1), enumerable: true, writable: true, configurable: true });
    }
    return result;
  } finally { state.active.delete(value); }
}

/** No implicit schema upgrade: valid legacy input retains {pointer, equals}. */
export function parseWitness(value: unknown): WitnessSpec {
  const raw = container(value, "Witness");
  const state = budget();
  let result: WitnessSpec;
  if (Object.hasOwn(raw, "schemaVersion")) {
    const top = fields(raw, ["schemaVersion", "all"], "Versioned witness");
    if (top.schemaVersion !== 1) throw new WitnessError("Unsupported witness schemaVersion");
    if (!Array.isArray(top.all) || !top.all.length || top.all.length > 16) throw new WitnessError("Witness requires 1–16 predicates");
    const entries = copyJson(top.all, state) as unknown[];
    result = { schemaVersion: 1, all: entries.map(value => {
      const candidate = container(value, "Witness predicate");
      const operation = member(candidate, "op");
      if (!operation.found) throw new WitnessError("Witness predicate is missing op");
      if (operation.value === "exists") {
        const entry = fields(candidate, ["op", "pointer"], "Exists predicate");
        return { op: "exists", pointer: pointerText(entry.pointer) };
      }
      if (operation.value === "equals") {
        const entry = fields(candidate, ["op", "pointer", "value"], "Equals predicate");
        return { op: "equals", pointer: pointerText(entry.pointer), value: entry.value as JsonValue };
      }
      throw new WitnessError("Unsupported witness operation");
    }) };
  } else {
    const legacy = fields(raw, ["pointer", "equals"], "Legacy witness");
    result = { pointer: pointerText(legacy.pointer), equals: copyJson(legacy.equals, state) };
  }
  if (Buffer.byteLength(JSON.stringify(result)) > MAX_BYTES) throw new WitnessError("Witness definition exceeds the 64 KiB limit");
  return result;
}

function arrayIndex(token: string): boolean {
  if (!token.length || token.length > 1 && token[0] === "0") return false;
  for (const char of token) if (char < "0" || char > "9") return false;
  return Number.isSafeInteger(Number(token));
}
function lookup(body: unknown, path: string): { found: boolean; value?: unknown } {
  let current = body;
  for (const escaped of path.slice(1).split("/")) {
    const key = escaped.split("~1").join("/").split("~0").join("~");
    if (current === null || typeof current !== "object") return { found: false };
    if (Array.isArray(current)) { if (!arrayIndex(key) || Number(key) >= current.length) return { found: false }; }
    else container(current, "Witness body");
    const entry = member(current, key);
    if (!entry.found) return { found: false };
    current = entry.value;
  }
  return { found: true, value: current };
}

/** Structural exists is operator-declared evidence, never automatic sensitivity/impact. */
export function evaluateWitness(body: unknown, specification: unknown): boolean {
  const spec = parseWitness(specification);
  const predicates: WitnessPredicate[] = "all" in spec ? spec.all : [{ op: "equals", pointer: spec.pointer, value: spec.equals }];
  return predicates.every(predicate => {
    const selected = lookup(body, predicate.pointer);
    if (!selected.found) return false;
    const actual = copyJson(selected.value, budget());
    return predicate.op === "exists" || canonical(actual) === canonical(predicate.value);
  });
}
