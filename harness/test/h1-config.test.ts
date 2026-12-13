import { afterEach, expect, test } from "bun:test";
import { mkdirSync, rmSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { parseH1Config } from "../src/h1-config";
import { inside, newId, ROOT } from "../src/paths";

const dirs: string[] = [];
afterEach(() => { for (const path of dirs.splice(0)) rmSync(path, { recursive: true, force: true }); });

test("H1 runtime defaults to exclusive cache-only metadata and bounded context/call quotas", () => {
  const all = parseH1Config({});
  expect(all.reportIds).toBe("all-local"); expect(all.bodyAccess).toBe("metadata-only");
  const value = parseH1Config({ reportIds: ["123", 124] });
  expect(value.reportIds).toEqual(["123", "124"]); expect(value.directory).toBe(inside("research/corpus/hackerone"));
  expect(value.bodyAccess).toBe("metadata-only"); expect(value.exclusive).toBe(true);
  expect(value.maxSearchCalls).toBe(2); expect(value.maxReadCalls).toBe(2); expect(value.maxContextBytes).toBe(8192);
});

test("private reference is explicit and all archive paths remain project-local without symlinks", () => {
  const path = join(ROOT, ".state/harness/tests", newId("h1_config")); mkdirSync(path, { recursive: true }); dirs.push(path);
  const data = join(path, "archive"); mkdirSync(data); const link = join(path, "symlink"); symlinkSync(data, link);
  const value = parseH1Config({ reportIds: ["123"], directory: data, bodyAccess: "private-reference", exclusive: false });
  expect(value.directory).toBe(data); expect(value.bodyAccess).toBe("private-reference"); expect(value.exclusive).toBe(false);
  for (const directory of ["/tmp/not-a-project-archive", "../../outside-project", "", "   ", link]) expect(() => parseH1Config({ reportIds: ["123"], directory })).toThrow();
});

test("known numeric ID allowlists are bounded, canonical, distinct and never auto-enumerated", () => {
  expect(parseH1Config({ reportIds: "all-local" }).reportIds).toBe("all-local");
  expect(parseH1Config({ reportIds: Array.from({ length: 32 }, (_, index) => String(index + 1)) }).reportIds).toHaveLength(32);
  for (const reportIds of [[], Array.from({ length: 33 }, (_, index) => String(index + 1)), ["123", 123], ["0"], ["00123"], ["../123"], [true], [Number.MAX_SAFE_INTEGER + 1], ["https://hackerone.com/reports/123"]]) {
    expect(() => parseH1Config({ reportIds })).toThrow();
  }
  for (const reportIds of ["all", "*", "123", true, null]) expect(() => parseH1Config({ reportIds })).toThrow();
});

test("fetch-on-miss, arbitrary headers/URLs and unsupported fields cannot expand runtime capabilities", () => {
  for (const extra of [{ fetchOnMiss: true }, { url: "https://outside.invalid" }, { headers: { Authorization: "not-a-runtime-capability" } }, { maxRequests: 999 }, { context: "load all report bodies" }]) {
    expect(() => parseH1Config({ reportIds: ["123"], ...extra })).toThrow();
  }
  for (const value of [null, [], "archive", 123]) expect(() => parseH1Config(value)).toThrow();
});

test("runtime call and total-context budgets reject unbounded, noninteger or coerced values", () => {
  expect(parseH1Config({ reportIds: ["123"], maxSearchCalls: 1, maxReadCalls: 8, maxContextBytes: 32768 })).toMatchObject({ maxSearchCalls: 1, maxReadCalls: 8, maxContextBytes: 32768 });
  for (const field of ["maxSearchCalls", "maxReadCalls"]) for (const value of [0, -1, 9, 1.5, NaN, Infinity, "2"]) expect(() => parseH1Config({ reportIds: ["123"], [field]: value })).toThrow();
  for (const value of [0, 1023, 32769, 1.5, "8192", Infinity]) expect(() => parseH1Config({ reportIds: ["123"], maxContextBytes: value })).toThrow();
  for (const value of ["public", "full", true, null]) expect(() => parseH1Config({ reportIds: ["123"], bodyAccess: value })).toThrow();
  for (const value of ["true", 1, null]) expect(() => parseH1Config({ reportIds: ["123"], exclusive: value })).toThrow();
});

test("reviewed references require an exact project-local manifest pin without opening files or enabling body access", () => {
  expect(Object.hasOwn(parseH1Config({}), "reviewedBundle")).toBe(false);
  const pin = { manifestPath: "harness/reference-bundles/synthetic/manifest.json", sha256: "a".repeat(64) };
  const config = parseH1Config({ reviewedBundle: pin });
  expect(config.reviewedBundle).toEqual({ ...pin, manifestPath: inside(pin.manifestPath) });
  expect(config.bodyAccess).toBe("metadata-only"); expect(config.maxContextBytes).toBe(8192);
  for (const reviewedBundle of [null, [], true, { ...pin, sha256: "A".repeat(64) }, { ...pin, sha256: "a".repeat(63) }, { ...pin, manifestPath: "../../outside.json" }, { ...pin, manifestPath: "https://example.invalid/manifest.json" }, { manifestPath: pin.manifestPath }, { ...pin, fetchOnMiss: true }]) expect(() => parseH1Config({ reviewedBundle })).toThrow();
});

test("private method selectors require distinct canonical IDs, an exact bundle pin and explicit private body access", () => {
  const pin = { manifestPath: "harness/reference-bundles/synthetic/manifest.json", sha256: "a".repeat(64) }, id = "mth_" + "1".repeat(16);
  const config = parseH1Config({ reviewedBundle: pin, methodIds: [id], bodyAccess: "private-reference" });
  expect(config.methodIds).toEqual([id]); expect(Object.hasOwn(parseH1Config({}), "methodIds")).toBe(false);
  for (const methodIds of [[], [id, id], ["mth_" + "A".repeat(16)], ["../method"], [true], "all", null, Array.from({ length: 33 }, (_, index) => "mth_" + index.toString(16).padStart(16, "0"))]) expect(() => parseH1Config({ reviewedBundle: pin, methodIds, bodyAccess: "private-reference" })).toThrow();
  expect(() => parseH1Config({ methodIds: [id], bodyAccess: "private-reference" })).toThrow("pinned");
  expect(() => parseH1Config({ reviewedBundle: pin, methodIds: [id] })).toThrow("private-reference");
});
