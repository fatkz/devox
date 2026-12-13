import { inside } from "./paths";
import { h1ReportId } from "./h1-format";

export interface H1Config {
  directory: string;
  reportIds: string[] | "all-local";
  bodyAccess: "metadata-only" | "private-reference";
  exclusive: boolean;
  maxSearchCalls: number;
  maxReadCalls: number;
  maxContextBytes: number;
  reviewedBundle?: { manifestPath: string; sha256: string };
  methodIds?: string[];
}
/** Explicit local references only: model tools never fetch the source. */
export function parseH1Config(value: unknown): H1Config {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("hackerone must be an object");
  const raw = value as Record<string, unknown>;
  const allowed = new Set(["directory", "reportIds", "bodyAccess", "exclusive", "maxSearchCalls", "maxReadCalls", "maxContextBytes", "reviewedBundle", "methodIds"]);
  if (Object.keys(raw).some(key => !allowed.has(key))) throw new Error("Unknown HackerOne configuration field; runtime network retrieval is not supported");
  let reportIds: H1Config["reportIds"] = "all-local";
  if (raw.reportIds !== undefined && raw.reportIds !== "all-local") {
    if (!Array.isArray(raw.reportIds) || !raw.reportIds.length || raw.reportIds.length > 32) throw new Error("hackerone.reportIds requires all-local or1..32 explicit IDs");
    reportIds = raw.reportIds.map(id => { if (typeof id !== "string" && typeof id !== "number") throw new Error("Invalid report ID"); return h1ReportId(id); });
    if (new Set(reportIds).size !== reportIds.length) throw new Error("Duplicate HackerOne report ID");
  }
  if (raw.directory !== undefined && (typeof raw.directory !== "string" || !raw.directory.trim())) throw new Error("Invalid HackerOne directory");
  if (raw.bodyAccess !== undefined && !["metadata-only", "private-reference"].includes(String(raw.bodyAccess))) throw new Error("Invalid HackerOne body access");
  if (raw.exclusive !== undefined && typeof raw.exclusive !== "boolean") throw new Error("Invalid HackerOne exclusive flag");
  let reviewedBundle: H1Config["reviewedBundle"];
  if (raw.reviewedBundle !== undefined) {
    const bundle = raw.reviewedBundle as Record<string, unknown>;
    if (!bundle || typeof bundle !== "object" || Array.isArray(bundle) || Object.keys(bundle).some(key => !["manifestPath", "sha256"].includes(key)) || typeof bundle.manifestPath !== "string" || !bundle.manifestPath.trim() || bundle.manifestPath.includes("://") || typeof bundle.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(bundle.sha256)) throw new Error("reviewedBundle requires a project manifestPath and exact SHA-256 pin");
    reviewedBundle = { manifestPath: inside(bundle.manifestPath), sha256: bundle.sha256 };
  }
  let methodIds: string[] | undefined;
  if (raw.methodIds !== undefined) {
    if (!Array.isArray(raw.methodIds) || raw.methodIds.length < 1 || raw.methodIds.length > 32 || raw.methodIds.some(id => typeof id !== "string" || !/^mth_[a-f0-9]{16}$/.test(id)) || new Set(raw.methodIds).size !== raw.methodIds.length) throw new Error("methodIds requires1..32 distinct canonical private method IDs");
    if (!reviewedBundle || raw.bodyAccess !== "private-reference") throw new Error("Private H1 methods require a pinned reviewed bundle and explicit private-reference body access");
    methodIds = [...raw.methodIds] as string[];
  }
  const integer = (key: string, fallback: number, min: number, max: number): number => {
    const result = raw[key] ?? fallback;
    if (!Number.isSafeInteger(result) || Number(result) < min || Number(result) > max) throw new Error(`hackerone.${key} must be ${min}..${max}`);
    return Number(result);
  };
  return { directory: inside((raw.directory as string | undefined) ?? "research/corpus/hackerone"), reportIds,
    bodyAccess: raw.bodyAccess === "private-reference" ? "private-reference" : "metadata-only", exclusive: raw.exclusive !== false,
    maxSearchCalls: integer("maxSearchCalls", 2, 1, 8), maxReadCalls: integer("maxReadCalls", 2, 1, 8),
    maxContextBytes: integer("maxContextBytes", 8192, 1024, 32768), ...(reviewedBundle ? { reviewedBundle } : {}), ...(methodIds ? { methodIds } : {}) };
}
