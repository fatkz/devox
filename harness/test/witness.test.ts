import { expect, test } from "bun:test";
import { evaluateWitness, parseWitness, WitnessError } from "../src/witness";

test("legacy witnesses preserve exact normalized JSON shape and expected-value insertion order", () => {
  const equals = { second: 2, first: { nested: true } };
  const parsed = parseWitness({ equals, pointer: "/payload" });
  expect(JSON.stringify(parsed)).toBe(JSON.stringify({ pointer: "/payload", equals }));
  expect(Object.hasOwn(parsed, "schemaVersion")).toBe(false);
  expect(evaluateWitness({ payload: { first: { nested: true }, second: 2 } }, parsed)).toBe(true);
  equals.first.nested = false;
  expect(evaluateWitness({ payload: { first: { nested: true }, second: 2 } }, parsed)).toBe(true);
});

test("versioned field witnesses require every declared structural/data predicate", () => {
  const witness = { schemaVersion: 1, all: [
    { op: "exists", pointer: "/private_note" },
    { op: "equals", pointer: "/owner_id", value: "owned-a" },
    { op: "equals", pointer: "/visibility", value: "private" },
  ] };
  expect(evaluateWitness({ private_note: "protected", owner_id: "owned-a", visibility: "private" }, witness)).toBe(true);
  expect(evaluateWitness({ owner_id: "owned-a", visibility: "private" }, witness)).toBe(false);
  expect(evaluateWitness({ private_note: "protected", owner_id: "owned-b", visibility: "private" }, witness)).toBe(false);
  expect(evaluateWitness({ private_note: "protected", owner_id: "owned-a", visibility: "public" }, witness)).toBe(false);
});

test("missing and explicit null are distinct; false, zero and empty string exist", () => {
  const exists = { schemaVersion: 1, all: [{ op: "exists", pointer: "/field" }] };
  expect(evaluateWitness({}, exists)).toBe(false);
  for (const field of [null, false, 0, "", {}, []]) expect(evaluateWitness({ field }, exists)).toBe(true);
  expect(evaluateWitness({}, { pointer: "/field", equals: null })).toBe(false);
  expect(evaluateWitness({ field: null }, { pointer: "/field", equals: null })).toBe(true);
  expect(evaluateWitness({ field: false }, { pointer: "/field", equals: 0 })).toBe(false);
});

test("object equality is canonical and array order remains meaningful", () => {
  const spec = { schemaVersion: 1, all: [{ op: "equals", pointer: "/value", value: { items: [1, { z: 2, a: 3 }], stable: true } }] };
  expect(evaluateWitness({ value: { stable: true, items: [1, { a: 3, z: 2 }] } }, spec)).toBe(true);
  expect(evaluateWitness({ value: { stable: true, items: [{ a: 3, z: 2 }, 1] } }, spec)).toBe(false);
});

test("JSON pointers decode escapes, preserve empty keys and address real array members", () => {
  const body = { "a~/b": [{ "": "protected" }] };
  expect(evaluateWitness(body, { pointer: "/a~0~1b/0/", equals: "protected" })).toBe(true);
  expect(evaluateWitness({ "": 7 }, { pointer: "/", equals: 7 })).toBe(true);
  for (const pointer of ["/a~0~1b/01/", "/a~0~1b/-1/", "/a~0~1b/-/", "/a~0~1b/length"]) {
    expect(evaluateWitness(body, { schemaVersion: 1, all: [{ op: "exists", pointer }] })).toBe(false);
  }
  const array: unknown[] = [];
  Object.defineProperty(array, "4294967295", { value: "not-a-JSON-array-member", enumerable: true });
  expect(evaluateWitness({ array }, { schemaVersion: 1, all: [{ op: "exists", pointer: "/array/4294967295" }] })).toBe(false);
});

test("own JSON data cannot be confused with inherited properties or prototype mutation", () => {
  const body = JSON.parse('{"__proto__":{"private":true},"constructor":"owned-value"}');
  expect(evaluateWitness(body, { pointer: "/__proto__/private", equals: true })).toBe(true);
  expect(evaluateWitness(body, { pointer: "/constructor", equals: "owned-value" })).toBe(true);
  const expected = JSON.parse('{"__proto__":{"private":true}}');
  expect(evaluateWitness({ field: expected }, { pointer: "/field", equals: expected })).toBe(true);
  expect(Object.hasOwn(Object.prototype, "private")).toBe(false);
  expect(() => evaluateWitness(Object.create({ field: "inherited" }), { pointer: "/field", equals: "inherited" })).toThrow(WitnessError);
});

test("unsupported, mixed or malformed witness definitions fail before evaluation", () => {
  const invalid: unknown[] = [null, [], "witness", {}, { pointer: "/x" }, { pointer: "/x", equals: undefined },
    { pointer: "", equals: 1 }, { pointer: "x", equals: 1 }, { pointer: "/x~2", equals: 1 }, { pointer: "/x~", equals: 1 },
    { pointer: "/x", equals: 1, ignored: true }, { schemaVersion: 2, all: [{ op: "exists", pointer: "/x" }] },
    { schemaVersion: 1, all: [] }, { schemaVersion: 1, all: {} },
    { schemaVersion: 1, all: [{ op: "regex", pointer: "/x", value: ".*" }] },
    { schemaVersion: 1, all: [{ op: "exists", pointer: "/x", value: true }] },
    { schemaVersion: 1, all: [{ op: "equals", pointer: "/x", equals: true }] },
    { schemaVersion: 1, all: [{ op: "exists", pointer: "/x" }], pointer: "/x", equals: 1 },
  ];
  for (const value of invalid) expect(() => evaluateWitness({ x: true }, value)).toThrow(WitnessError);
});

test("configuration and response getters are rejected without execution", () => {
  let calls = 0;
  const witness = { pointer: "/x" };
  Object.defineProperty(witness, "equals", { enumerable: true, get: () => { calls++; return 1; } });
  expect(() => parseWitness(witness)).toThrow(WitnessError);
  const body = {};
  Object.defineProperty(body, "x", { enumerable: true, get: () => { calls++; return "secret"; } });
  expect(() => evaluateWitness(body, { schemaVersion: 1, all: [{ op: "exists", pointer: "/x" }] })).toThrow(WitnessError);
  expect(calls).toBe(0);
});

test("only finite, plain and acyclic expected JSON is admitted", () => {
  const cycle: Record<string, unknown> = {}; cycle.self = cycle;
  const symbolValue = { [Symbol("secret")]: true };
  const sparse = new Array(2); sparse[1] = "late";
  for (const equals of [NaN, Infinity, -Infinity, 1n, () => true, new Date(), cycle, symbolValue, sparse]) {
    expect(() => parseWitness({ pointer: "/x", equals })).toThrow(WitnessError);
  }
  const shared = { stable: 1 };
  expect(evaluateWitness({ x: [{ stable: 1 }, { stable: 1 }] }, { pointer: "/x", equals: [shared, shared] })).toBe(true);
});

test("predicate, pointer, depth, node and UTF-8 byte limits are enforced", () => {
  expect(() => parseWitness({ schemaVersion: 1, all: Array.from({ length: 17 }, () => ({ op: "exists", pointer: "/x" })) })).toThrow(WitnessError);
  expect(() => parseWitness({ pointer: "/" + "x".repeat(512), equals: 1 })).toThrow(WitnessError);
  let deep: unknown = true; for (let index = 0; index < 40; index++) deep = { nested: deep };
  for (const equals of [deep, new Array(8193).fill(null), "x".repeat(65537), "\u0000".repeat(12000), "界".repeat(24000)]) {
    expect(() => parseWitness({ pointer: "/x", equals })).toThrow(WitnessError);
  }
  expect(() => evaluateWitness({ x: "x".repeat(65537) }, { schemaVersion: 1, all: [{ op: "exists", pointer: "/x" }] })).toThrow(WitnessError);
});
