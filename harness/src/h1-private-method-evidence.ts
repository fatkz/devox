import { join } from "node:path";
import { sha256 } from "./paths";
import { canonical } from "./skill-review";
import type { Profile } from "./types";
import type { H1ReferenceEvidenceInput } from "./h1-reference-evidence";
import { decodeH1ReviewedSubset, readH1PortableSnapshot } from "./h1-reviewed-evidence";
import { verifyReviewedH1Subset } from "./h1-reviewed-bundle";
import { recomputePrivateH1MethodRead } from "./h1-private-method";

const HASH = /^[a-f0-9]{64}$/, METHOD = /^mth_[a-f0-9]{16}$/, REPORT = /^[1-9][0-9]{0,63}$/;
export interface H1PrivateMethodEvidenceInput extends H1ReferenceEvidenceInput {
  expectedBundleSha256: string;
  profile: Profile;
  bodyAccess: "metadata-only" | "private-reference";
  methodIds: readonly string[];
  reportIds: readonly string[] | "all-local";
}
export class H1PrivateMethodEvidenceError extends Error {
  constructor() { super("Portable private HackerOne method evidence does not match its approved method and source bytes"); this.name = "H1PrivateMethodEvidenceError"; }
}
function fail(): never { throw new H1PrivateMethodEvidenceError(); }
function object(value: unknown): value is Record<string, any> { return Boolean(value && typeof value === "object" && !Array.isArray(value)); }
function closed(value: unknown, fields: string[]): asserts value is Record<string, any> {
  if (!object(value) || Object.keys(value).length !== fields.length || Object.keys(value).some(key => !fields.includes(key))) fail();
}
function readInputFor(receipt: Record<string, unknown>, snapshot: Record<string, any>): Parameters<typeof recomputePrivateH1MethodRead>[0] {
  closed(snapshot.readInput, ["reportId", "methodId", "focus", "cursor", "maxBytes"]);
  const input = snapshot.readInput, args = receipt.args;
  if (!object(args) || Object.keys(args).some(key => !["reportId", "section", "focus", "cursor", "maxBytes"].includes(key)) || args.reportId !== input.reportId || typeof input.reportId !== "string" || !REPORT.test(input.reportId) || typeof input.methodId !== "string" || !METHOD.test(input.methodId)
    || args.section !== "private_method_" + input.methodId || (args.focus ?? "overview") !== input.focus) fail();
  const requested = args.maxBytes ?? 3072;
  if (!Number.isSafeInteger(requested) || requested < 1024 || requested > 4096 || !Number.isSafeInteger(input.maxBytes) || input.maxBytes < 1024 || input.maxBytes > requested || typeof input.cursor !== "string") fail();
  if (args.cursor !== undefined ? args.cursor !== input.cursor : !/^pm1:[a-f0-9]{64}:[a-f0-9]{64}:[1-9][0-9]{0,63}:(?:overview|reproduction|impact|conditions):0$/.test(input.cursor)) fail();
  return input as Parameters<typeof recomputePrivateH1MethodRead>[0];
}

/** Pure copied-evidence verification after bounded run-local snapshot loading. No live inputs are read. */
export function verifyH1PrivateMethodToolEvidence(input: H1PrivateMethodEvidenceInput): boolean {
  const receipt = input.receipt, result = receipt.result;
  if (receipt.tool !== "read_hackerone_report" || receipt.success !== true || !object(result) || result.status !== "available") return false;
  try {
    if (result.kind !== "h1-private-method" || input.profile !== "skill-rag" || input.bodyAccess !== "private-reference" || typeof input.expectedBundleSha256 !== "string" || !HASH.test(input.expectedBundleSha256) || result.bundleSha256 !== input.expectedBundleSha256
      || !Array.isArray(input.methodIds) || !input.methodIds.length || input.methodIds.length > 32 || input.methodIds.some(id => typeof id !== "string" || !METHOD.test(id)) || new Set(input.methodIds).size !== input.methodIds.length || typeof result.methodId !== "string" || !input.methodIds.includes(result.methodId)) fail();
    if (input.reportIds !== "all-local" && (!Array.isArray(input.reportIds) || !input.reportIds.length || input.reportIds.some(id => typeof id !== "string" || !REPORT.test(id)) || new Set(input.reportIds).size !== input.reportIds.length)) fail();
    const key = join("evidence", "h1-methods", sha256(JSON.stringify(result)) + ".proof.json"), snapshot = readH1PortableSnapshot(input, key);
    closed(snapshot, ["schemaVersion", "kind", "readInput", "result", "bundle"]);
    if (snapshot.schemaVersion !== 1 || snapshot.kind !== "h1-private-method-proof-snapshot" || canonical(snapshot.result) !== canonical(result)) fail();
    const readInput = readInputFor(receipt, snapshot), subset = decodeH1ReviewedSubset(snapshot.bundle);
    if (readInput.methodId !== result.methodId || readInput.reportId !== result.reportId || subset.manifestSha256 !== input.expectedBundleSha256) fail();
    const verified = verifyReviewedH1Subset(subset, input.expectedBundleSha256), method = verified.methods.get(result.methodId);
    if (!verified.manifest.methodIds || !method || !method.sourceReportIds.includes(readInput.reportId) || input.reportIds !== "all-local" && method.sourceReportIds.some(id => !input.reportIds.includes(id))) fail();
    const expected = recomputePrivateH1MethodRead(readInput, subset, input.expectedBundleSha256);
    if (expected.status !== "available" || canonical(expected) !== canonical(result)) fail();
    return true;
  } catch { throw new H1PrivateMethodEvidenceError(); }
}
