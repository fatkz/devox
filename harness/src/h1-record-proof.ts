import { types } from "node:util";
import { sha256 } from "./paths";
import { canonicalStaging, parseStagingRecord, type StagingRecord, type StagingRecordType } from "./h1-staging-schema";

export interface RecordProof {
  recordType: StagingRecordType;
  id: string;
  recordSha256: string;
  index: number;
  siblings: { side: "left" | "right"; sha256: string }[];
}
export interface RecordProofIndex {
  readonly root: string;
  readonly count: number;
  proofFor(recordType: StagingRecordType, id: string): RecordProof;
  recordHashFor(recordType: StagingRecordType, id: string): string;
}

const MAX_RECORDS = 200000, MAX_DEPTH = 18, HASH = /^[a-f0-9]{64}$/;
const TYPES = new Set<StagingRecordType>(["h1.source", "h1.report_inventory", "h1.fragment", "h1.report_card", "h1.search_card", "h1.method_candidate"]);
function invalid(message: string): never { throw new Error("Invalid H1 record proof: " + message); }
function plain(value: unknown): asserts value is Record<string, unknown> {
  if (!value || typeof value !== "object" || types.isProxy(value) || Array.isArray(value)) invalid("plain data object required");
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null || Object.getOwnPropertySymbols(value).length) invalid("plain data object required");
}
function fields(value: unknown, names: string[]): Record<string, unknown> {
  plain(value);
  const keys = Object.getOwnPropertyNames(value);
  if (keys.length !== names.length || keys.some(key => !names.includes(key))) invalid("unknown or missing proof field");
  const result = Object.create(null) as Record<string, unknown>;
  for (const key of names) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, "value")) invalid("accessor or hidden data is not allowed");
    result[key] = descriptor.value;
  }
  return result;
}
function array(value: unknown, maximum: number): unknown[] {
  if (!value || typeof value !== "object" || types.isProxy(value) || !Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || Object.getOwnPropertySymbols(value).length) invalid("plain bounded array required");
  const length = Object.getOwnPropertyDescriptor(value, "length")?.value;
  if (!Number.isSafeInteger(length) || length < 0 || length > maximum || Object.getOwnPropertyNames(value).length !== length + 1) invalid("sparse, extended or oversized array");
  const result: unknown[] = [];
  for (let index = 0; index < length; index++) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, "value")) invalid("sparse array or accessor is not allowed");
    result.push(descriptor.value);
  }
  return result;
}
/** Reject executable object wrappers before the closed schema inspects their data. */
function inertRecord(value: unknown): void {
  let nodes = 0;
  const stack = new Set<object>();
  const visit = (entry: unknown, depth: number): void => {
    if (++nodes > 10000 || depth > 20) invalid("record node/depth bound exceeded");
    if (!entry || typeof entry !== "object") return;
    if (types.isProxy(entry) || stack.has(entry)) invalid("proxy or cyclic record is not allowed");
    stack.add(entry);
    try {
      if (Array.isArray(entry)) { for (const child of array(entry, 256)) visit(child, depth + 1); }
      else {
        plain(entry);
        const keys = Object.getOwnPropertyNames(entry);
        if (keys.length > 128) invalid("record key bound exceeded");
        for (const key of keys) {
          const descriptor = Object.getOwnPropertyDescriptor(entry, key);
          if (!descriptor?.enumerable || !Object.hasOwn(descriptor, "value")) invalid("record accessor or hidden data is not allowed");
          visit(descriptor.value, depth + 1);
        }
      }
    } finally { stack.delete(entry); }
  };
  visit(value, 0);
}
function parsed(value: StagingRecord): StagingRecord { inertRecord(value); return parseStagingRecord(value); }
function identity(record: StagingRecord): string {
  if (record.recordType === "h1.source") return record.sourceId;
  if (record.recordType === "h1.fragment") return record.fragmentId;
  if (record.recordType === "h1.method_candidate") return record.methodId;
  return record.recordType === "h1.report_inventory" ? record.reportId : record.cardId;
}
function keyFor(recordType: unknown, id: unknown): string {
  if (typeof recordType !== "string" || !TYPES.has(recordType as StagingRecordType) || typeof id !== "string" || !/^[A-Za-z0-9_]{1,128}$/.test(id)) invalid("unknown record identity");
  return recordType + ":" + id;
}
function leaf(recordType: StagingRecordType, id: string, digest: string): string { return sha256(canonicalStaging(["leaf", recordType, id, digest])); }
function parent(left: string, right: string): string { return sha256(canonicalStaging(["node", left, right])); }
function height(count: number): number { let result = 0; for (; count > 1; count = Math.ceil(count / 2)) result++; return result; }

/** Deterministic membership only; these hashes do not establish semantic correctness or review. */
export function buildRecordProofs(records: StagingRecord[]): RecordProofIndex {
  const rows = array(records, MAX_RECORDS).map(value => {
    const record = parsed(value as StagingRecord), id = identity(record);
    return { key: keyFor(record.recordType, id), recordType: record.recordType, id, recordSha256: sha256(canonicalStaging(record)) };
  });
  rows.sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
  const positions = new Map<string, number>();
  for (let index = 0; index < rows.length; index++) {
    if (positions.has(rows[index].key)) invalid("duplicate record identity");
    positions.set(rows[index].key, index);
  }
  // Only hashes and identity metadata are retained. Proof arrays are allocated on demand.
  const levels: string[][] = [rows.map(row => leaf(row.recordType, row.id, row.recordSha256))];
  while (levels.at(-1)!.length > 1) {
    const prior = levels.at(-1)!, next: string[] = [];
    for (let index = 0; index < prior.length; index += 2) next.push(parent(prior[index], prior[index + 1] ?? prior[index]));
    levels.push(next);
  }
  const root = rows.length ? levels.at(-1)![0] : sha256(canonicalStaging(["empty"]));
  const positionFor = (recordType: StagingRecordType, id: string): number => {
    const position = positions.get(keyFor(recordType, id));
    if (position === undefined) invalid("unknown record identity");
    return position;
  };
  return Object.freeze({
    root, count: rows.length,
    recordHashFor(recordType: StagingRecordType, id: string): string { return rows[positionFor(recordType, id)].recordSha256; },
    proofFor(recordType: StagingRecordType, id: string): RecordProof {
      const index = positionFor(recordType, id), row = rows[index], siblings: RecordProof["siblings"] = [];
      let cursor = index;
      for (let level = 0; level < levels.length - 1; level++) {
        const hashes = levels[level], left = cursor % 2 === 1;
        siblings.push({ side: left ? "left" : "right", sha256: hashes[left ? cursor - 1 : cursor + 1] ?? hashes[cursor] });
        cursor = Math.floor(cursor / 2);
      }
      return { recordType: row.recordType, id: row.id, recordSha256: row.recordSha256, index, siblings };
    },
  });
}

interface RecordCommitment {
  record: StagingRecord;
  canonical: string;
  recordType: StagingRecordType;
  id: string;
  recordSha256: string;
  leafSha256: string;
}

export interface RecordProofSubject {
  /** Detached closed-schema data; membership still requires verify for each root. */
  readonly record: StagingRecord;
  readonly canonicalBytes: number;
  verify(proof: RecordProof, root: string, count: number): void;
}
export interface RecordProofVerifier {
  parse(record: StagingRecord): RecordProofSubject;
}

function commitRecord(value: StagingRecord): RecordCommitment {
  const record = parsed(value), encoded = canonicalStaging(record);
  const recordType = record.recordType, id = identity(record), recordSha256 = sha256(encoded);
  return { record, canonical: encoded, recordType, id, recordSha256, leafSha256: leaf(recordType, id, recordSha256) };
}
function freezeRecord<T>(value: T): T {
  if (value !== null && typeof value === "object") {
    for (const child of Object.values(value)) freezeRecord(child);
    Object.freeze(value);
  }
  return value;
}
function verifyCommittedProof(
  checked: RecordCommitment, proof: RecordProof, root: string, count: number,
  hashParent: (left: string, right: string) => string,
): void {
  if (typeof root !== "string" || !HASH.test(root) || !Number.isSafeInteger(count) || count < 1 || count > MAX_RECORDS) invalid("root or positive record count is invalid");
  const data = fields(proof, ["recordType", "id", "recordSha256", "index", "siblings"]);
  if (data.recordType !== checked.recordType || data.id !== checked.id || data.recordSha256 !== checked.recordSha256) invalid("record identity or canonical hash differs");
  if (!Number.isSafeInteger(data.index) || (data.index as number) < 0 || (data.index as number) >= count) invalid("proof index is outside the tree");
  const siblings = array(data.siblings, MAX_DEPTH);
  if (siblings.length !== height(count)) invalid("proof height differs from the bound count");
  let current = checked.leafSha256, cursor = data.index as number, width = count;
  for (const sibling of siblings) {
    const node = fields(sibling, ["side", "sha256"]), expectedSide = cursor % 2 ? "left" : "right";
    if (node.side !== expectedSide || typeof node.sha256 !== "string" || !HASH.test(node.sha256)) invalid("sibling direction or hash is invalid");
    if (expectedSide === "right" && cursor + 1 >= width && node.sha256 !== current) invalid("duplicate-last sibling differs from the current node");
    current = expectedSide === "left" ? hashParent(node.sha256, current) : hashParent(current, node.sha256);
    cursor = Math.floor(cursor / 2); width = Math.ceil(width / 2);
  }
  if (current !== root) invalid("membership root differs");
}
class CommittedRecordProofSubject implements RecordProofSubject {
  readonly record: StagingRecord;
  readonly canonicalBytes: number;
  readonly #commitment: RecordCommitment;
  readonly #hashParent: (left: string, right: string) => string;

  constructor(value: StagingRecord, hashParent: (left: string, right: string) => string) {
    const commitment = commitRecord(value);
    this.record = freezeRecord(commitment.record);
    this.canonicalBytes = Buffer.byteLength(commitment.canonical);
    this.#commitment = commitment;
    this.#hashParent = hashParent;
    Object.freeze(this);
  }
  verify(proof: RecordProof, root: string, count: number): void {
    verifyCommittedProof(this.#commitment, proof, root, count, this.#hashParent);
  }
}

/** Invocation-local memo of pure ordered hashes; every proof guard still runs. */
export function createRecordProofVerifier(): RecordProofVerifier {
  const parents = new Map<string, string>();
  const hashParent = (left: string, right: string): string => {
    const key = left + right;
    const previous = parents.get(key);
    if (previous !== undefined) return previous;
    const value = parent(left, right);
    if (parents.size < MAX_RECORDS * 2) parents.set(key, value);
    return value;
  };
  return Object.freeze({
    parse(record: StagingRecord): RecordProofSubject {
      return new CommittedRecordProofSubject(record, hashParent);
    },
  });
}

/** Verify an exact closed-schema record against an independently bound root and count. */
export function verifyRecordProof(record: StagingRecord, proof: RecordProof, root: string, count: number): void {
  verifyCommittedProof(commitRecord(record), proof, root, count, parent);
}
