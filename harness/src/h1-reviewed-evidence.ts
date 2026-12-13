import { constants, closeSync, fstatSync, openSync, readSync } from "node:fs";
import { join, relative } from "node:path";
import { types } from "node:util";
import { inside, sha256 } from "./paths";
import { canonical } from "./skill-review";
import type { H1ReferenceEvidenceInput } from "./h1-reference-evidence";
import { verifyReviewedH1Subset, type ReviewedH1Subset } from "./h1-reviewed-bundle";
import { recomputeReviewedH1Read, type ReviewedH1ReadInput } from "./h1-reviewed-reader";

export const H1_REVIEWED_PROOF_MAX_BYTES = 128 * 1024 * 1024;
const MAX_DECODED = 96 * 1024 * 1024, MAX_SOURCE = 64 * 1024 * 1024, MAX_HEADER = 16 * 1024 * 1024;
const HASH = /^[a-f0-9]{64}$/;
export interface H1ReviewedEvidenceInput extends H1ReferenceEvidenceInput { expectedBundleSha256: string }
export class H1ReviewedEvidenceError extends Error {
  constructor() { super("Portable reviewed HackerOne evidence does not match its approved records and source bytes"); this.name = "H1ReviewedEvidenceError"; }
}
function fail(): never { throw new H1ReviewedEvidenceError(); }
function object(value: unknown): value is Record<string, any> { return Boolean(value && typeof value === "object" && !Array.isArray(value)); }
function closed(value: unknown, fields: string[]): asserts value is Record<string, any> {
  if (!object(value) || Object.keys(value).length !== fields.length || Object.keys(value).some(key => !fields.includes(key))) fail();
}
function assertPortableSnapshotShape(value: unknown): void {
  let nodes = 0; const stack = new Set<object>();
  const visit = (entry: unknown, depth: number): void => {
    if (++nodes > 2000000 || depth > 64) fail();
    if (entry === null || typeof entry === "string" || typeof entry === "boolean") return;
    if (typeof entry === "number") { if (!Number.isSafeInteger(entry)) fail(); return; }
    if (!entry || typeof entry !== "object" || types.isProxy(entry) || stack.has(entry) || Object.getOwnPropertySymbols(entry).length) fail();
    const array = Array.isArray(entry), prototype = Object.getPrototypeOf(entry), keys = Object.getOwnPropertyNames(entry);
    if (array ? prototype !== Array.prototype || keys.length !== entry.length + 1 : prototype !== Object.prototype && prototype !== null) fail();
    if (keys.length > 2000000 - nodes + 1) fail(); stack.add(entry);
    try {
      let index = 0;
      for (const key of keys) {
        if (array && key === "length") continue;
        if (array && key !== String(index++)) fail();
        const descriptor = Object.getOwnPropertyDescriptor(entry, key); if (!descriptor?.enumerable || !Object.hasOwn(descriptor, "value")) fail();
        visit(descriptor.value, depth + 1);
      }
    } finally { stack.delete(entry); }
  };
  visit(value, 0);
}
/** Host pre-delivery bound for JSON wire snapshots; includes the writer's final LF. */
export function assertH1PortableSnapshotBounds(value: unknown): void {
  assertPortableSnapshotShape(value);
  if (Buffer.byteLength(JSON.stringify(value)) + 1 > H1_REVIEWED_PROOF_MAX_BYTES) fail();
}
/** Read only a manifest-recorded, bounded run-local portable snapshot. */
export function readH1PortableSnapshot(input: H1ReferenceEvidenceInput, key: string): Record<string, any> {
  const expected = input.recorded.get(key); if (typeof expected !== "string" || !HASH.test(expected)) fail();
  const dir = inside(input.dir), file = inside(join(dir, key)); if (relative(dir, file) !== key) fail();
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd); if (!stat.isFile() || stat.size > H1_REVIEWED_PROOF_MAX_BYTES) fail();
    const buffer = Buffer.alloc(stat.size + 1); let length = 0;
    while (length < buffer.length) { const read = readSync(fd, buffer, length, buffer.length - length, null); if (!read) break; length += read; }
    if (length !== stat.size) fail(); const raw = buffer.subarray(0, length); if (sha256(raw) !== expected) fail();
    const result = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw));
    // The file's actual size was checked above; do not invent an extra LF for
    // older recorded snapshots or serialize a large copied proof a second time.
    assertPortableSnapshotShape(result);
    return result;
  } finally { closeSync(fd); }
}
/** Canonical bounded wire decoding; format/membership/rights checks remain in the bundle verifier. */
export function decodeH1ReviewedSubset(input: unknown): ReviewedH1Subset {
  const privateSkills = object(input) && Object.hasOwn(input, "privateSkills");
  closed(input, ["schemaVersion", "kind", "manifestSha256", "recordMerkleRoot", "recordCount", "records", "sources", "sourceManifests", "manifestBase64", "reviewBase64", "reviewChecksumBase64", "validationBase64", "validationChecksumBase64", ...(privateSkills ? ["privateSkills"] : [])]);
  if (input.schemaVersion !== 1 || input.kind !== "h1-reviewed-bundle-subset" || !Array.isArray(input.records) || input.records.length > (privateSkills ? 200000 : 4096) || !Array.isArray(input.sources) || input.sources.length > (privateSkills ? 100000 : 256) || !Array.isArray(input.sourceManifests) || input.sourceManifests.length > 16) fail();
  if (privateSkills && (!Array.isArray(input.privateSkills) || !input.privateSkills.length || input.privateSkills.length > 32)) fail();
  let total = 0;
  const decode = (value: unknown, maximum: number): Buffer => {
    if (typeof value !== "string" || value.length > Math.ceil(maximum / 3) * 4 || value.length % 4) fail();
    const raw = Buffer.from(value, "base64"); if (raw.length > maximum || raw.toString("base64") !== value || (total += raw.length) > MAX_DECODED) fail();
    return raw;
  };
  return { schemaVersion: input.schemaVersion, kind: input.kind, manifestSha256: input.manifestSha256, recordMerkleRoot: input.recordMerkleRoot, recordCount: input.recordCount, records: input.records,
    manifestBytes: decode(input.manifestBase64, MAX_HEADER), reviewBytes: decode(input.reviewBase64, MAX_HEADER), reviewChecksumBytes: decode(input.reviewChecksumBase64, 256), validationBytes: decode(input.validationBase64, MAX_HEADER), validationChecksumBytes: decode(input.validationChecksumBase64, 256),
    sources: input.sources.map((source: unknown) => { closed(source, ["sourceId", "rawBase64"]); return { sourceId: source.sourceId, raw: decode(source.rawBase64, MAX_SOURCE) }; }),
    sourceManifests: input.sourceManifests.map((manifest: unknown) => { closed(manifest, ["sha256", "rawBase64"]); return { sha256: manifest.sha256, raw: decode(manifest.rawBase64, MAX_HEADER) }; }),
    ...(privateSkills ? { privateSkills: input.privateSkills.map((skill: unknown) => { closed(skill, ["methodId", "rawBase64"]); return { methodId: skill.methodId, raw: decode(skill.rawBase64, MAX_HEADER) }; }) } : {}) } as ReviewedH1Subset;
}
function readInputFor(receipt: Record<string, unknown>, snapshot: Record<string, any>): ReviewedH1ReadInput {
  closed(snapshot.readInput, ["reportId", "section", "focus", "cursor", "maxBytes"]);
  const input = snapshot.readInput, args = receipt.args;
  if (!object(args) || Object.keys(args).some(key => !["reportId", "section", "focus", "cursor", "maxBytes"].includes(key)) || args.reportId !== input.reportId || args.section !== "reviewed_report_0" || input.section !== args.section || (args.focus ?? "overview") !== input.focus) fail();
  const requested = args.maxBytes ?? 3072;
  if (!Number.isSafeInteger(requested) || requested < 1024 || requested > 4096 || !Number.isSafeInteger(input.maxBytes) || input.maxBytes < 1024 || input.maxBytes > requested || typeof input.cursor !== "string") fail();
  if (args.cursor !== undefined ? args.cursor !== input.cursor : !/^r1:[a-f0-9]{64}:[a-f0-9]{64}:(?:overview|reproduction|impact|conditions):0$/.test(input.cursor)) fail();
  return input as ReviewedH1ReadInput;
}

/** Sealed, copied bytes and operator declarations only; no original paths or caches are read. */
export function verifyH1ReviewedToolEvidence(input: H1ReviewedEvidenceInput): boolean {
  const receipt = input.receipt, result = receipt.result;
  if (receipt.tool !== "read_hackerone_report" || receipt.success !== true || !object(result) || result.status !== "available") return false;
  try {
    if (result.kind !== "h1-reviewed-card" || typeof input.expectedBundleSha256 !== "string" || !HASH.test(input.expectedBundleSha256) || result.bundleSha256 !== input.expectedBundleSha256) fail();
    const key = join("evidence", "h1-reviewed", sha256(JSON.stringify(result)) + ".proof.json"), snapshot = readH1PortableSnapshot(input, key);
    closed(snapshot, ["schemaVersion", "kind", "readInput", "result", "bundle"]);
    if (snapshot.schemaVersion !== 1 || snapshot.kind !== "h1-reviewed-proof-snapshot" || canonical(snapshot.result) !== canonical(result)) fail();
    const readInput = readInputFor(receipt, snapshot), subset = decodeH1ReviewedSubset(snapshot.bundle);
    if (subset.manifestSha256 !== input.expectedBundleSha256) fail();
    verifyReviewedH1Subset(subset as Parameters<typeof verifyReviewedH1Subset>[0], input.expectedBundleSha256);
    const expected = recomputeReviewedH1Read(readInput, subset as Parameters<typeof recomputeReviewedH1Read>[1], input.expectedBundleSha256);
    if (expected.status !== "available" || canonical(expected) !== canonical(result)) fail();
    return true;
  } catch { throw new H1ReviewedEvidenceError(); }
}
