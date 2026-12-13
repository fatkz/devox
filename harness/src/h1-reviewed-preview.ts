import { join } from "node:path";
import type { RunConfig } from "./types";
import { ReviewedH1Reader, type ReviewedH1Focus } from "./h1-reviewed-reader";
import { H1Store } from "./h1-store";
import { H1MarkdownStore } from "./h1-markdown";
import { boundH1ReferenceFingerprint, reviewedH1SourceEligible, mergePrivateH1Cards } from "./h1-runtime";
import { h1ReportId } from "./h1-format";
import { PrivateH1MethodReader } from "./h1-private-method";
import { loadReviewedH1Bundle } from "./h1-reviewed-bundle";

export interface ReviewedH1PreviewInput {
  config: RunConfig; query?: string; limit?: number; reportId?: string; methodId?: string; focus?: ReviewedH1Focus; cursor?: string; maxBytes?: number;
}
export interface ReviewedH1Preview {
  schemaVersion: 1; kind: "h1-reviewed-operator-preview"; status: "available" | "unavailable" | "baseline-no-retrieval";
  mode: "search" | "read" | "method"; result: Record<string, any>; resultBytes: number; previewBytes: number; maxResultBytes: number;
  referenceFingerprint?: string; bodyAccess?: "metadata-only" | "private-reference";
  modelCalls: 0; targetRequests: 0; sourceNetworkRequests: 0; runCreated: false; modelToolAuthorityGranted: false;
  inspection: "operator-only-no-runtime-budget-or-tool-authority-granted";
}
function invalid(message: string): never { throw new Error("Reviewed HackerOne preview: " + message); }
function integer(value: unknown, fallback: number, minimum: number, maximum: number, name: string): number {
  const result = value ?? fallback;
  if (typeof result !== "number" || !Number.isSafeInteger(result) || result < minimum || result > maximum) invalid(`${name} must be${minimum}..${maximum}`);
  return result;
}
function envelope(mode: ReviewedH1Preview["mode"], status: ReviewedH1Preview["status"], result: Record<string, any>, maximum: number, binding?: Pick<ReviewedH1Preview, "referenceFingerprint" | "bodyAccess">): ReviewedH1Preview {
  const output: ReviewedH1Preview = { schemaVersion: 1, kind: "h1-reviewed-operator-preview", status, mode, result, resultBytes: Buffer.byteLength(JSON.stringify(result)), previewBytes: 0, maxResultBytes: maximum,
    ...binding, modelCalls: 0, targetRequests: 0, sourceNetworkRequests: 0, runCreated: false, modelToolAuthorityGranted: false, inspection: "operator-only-no-runtime-budget-or-tool-authority-granted" };
  for (let count = 0; count < 8; count++) { const bytes = Buffer.byteLength(JSON.stringify(output)); if (bytes === output.previewBytes) break; output.previewBytes = bytes; }
  return output;
}

/** Explicit operator inspection, never a model tool or a target observation. */
export function previewReviewedH1(input: ReviewedH1PreviewInput): ReviewedH1Preview {
  if (!input || typeof input !== "object" || Array.isArray(input) || !input.config || typeof input.config !== "object") invalid("a parsed RunConfig is required");
  if (Object.entries(input).some(([key, value]) => value !== undefined && !["config", "query", "limit", "reportId", "methodId", "focus", "cursor", "maxBytes"].includes(key))) invalid("unsupported preview field; body access is configuration-only");
  const search = input.query !== undefined, read = input.reportId !== undefined, method = input.methodId !== undefined;
  if ([search, read, method].filter(Boolean).length !== 1) invalid("choose exactly one query, reportId or methodId");
  const mode = search ? "search" : method ? "method" : "read";
  let reportId: string | undefined, maximum: number, limit: number | undefined;
  if (search) {
    if (typeof input.query !== "string" || !input.query.trim() || input.query.length > 256 || /[\x00-\x1f\x7f]/.test(input.query)) invalid("query must be a short nonempty metadata query");
    if (input.focus !== undefined || input.cursor !== undefined) invalid("focus and cursor require reportId mode");
    maximum = integer(input.maxBytes, 2048, 256, 2048, "search maxBytes"); limit = integer(input.limit, 3, 1, 5, "limit");
  } else {
    if (method) { if (typeof input.methodId !== "string" || !/^mth_[a-f0-9]{16}$/.test(input.methodId)) invalid("methodId must be canonical"); }
    else { if (typeof input.reportId !== "string") invalid("reportId must be a positive decimal string"); reportId = h1ReportId(input.reportId); }
    if (input.limit !== undefined) invalid("limit applies only to query mode");
    if (input.focus !== undefined && !["overview", "reproduction", "impact", "conditions"].includes(input.focus)) invalid("unknown reviewed focus");
    const cursorPattern = method ? /^pm1:[a-f0-9]{64}:[a-f0-9]{64}:[1-9][0-9]{0,63}:(?:overview|reproduction|impact|conditions):(?:0|[1-9][0-9]*)$/ : /^r1:[a-f0-9]{64}:[a-f0-9]{64}:(?:overview|reproduction|impact|conditions):(?:0|[1-9][0-9]*)$/;
    if (input.cursor !== undefined && (typeof input.cursor !== "string" || input.cursor.length > 256 || !cursorPattern.test(input.cursor))) invalid("invalid reviewed cursor");
    maximum = integer(input.maxBytes, 3072, 1024, 4096, "read maxBytes");
  }
  // Baseline must not inspect the H1 configuration, files or bundle at all.
  if (input.config.profile === "baseline") return envelope(mode, "baseline-no-retrieval", { status: "unavailable", reason: "baseline-has-no-reference-retrieval" }, maximum);
  if (method && input.config.profile !== "skill-rag") return envelope(mode, "unavailable", { status: "unavailable", reason: "private_method_requires_skill_rag" }, maximum);
  const config = input.config.hackerone;
  if (!config?.reviewedBundle) invalid("a configured reviewed bundle pin is required");
  if (reportId && config.reportIds !== "all-local" && !config.reportIds.includes(reportId)) invalid("report is outside the configured local allowlist");
  if (method && !config.methodIds?.includes(input.methodId!)) invalid("method is outside the configured private selection");
  const bundle = loadReviewedH1Bundle(config.reviewedBundle);
  return bundle.withReadOperation(() => {
  const reader = new ReviewedH1Reader({ ...config.reviewedBundle!, bodyAccess: config.bodyAccess, verifiedBundle: bundle }), initial = boundH1ReferenceFingerprint(config, reader);
  const methods = (search || method) && input.config.profile === "skill-rag" && config.methodIds?.length
    ? new PrivateH1MethodReader({ ...config.reviewedBundle!, methodIds: config.methodIds, bodyAccess: config.bodyAccess, verifiedBundle: bundle }) : undefined;
  const hashes = search ? reader.sourceHashIndex() : new Map((method ? methods!.sourceReportIds(input.methodId!) : [reportId!]).map(id => [id, reader.sourceHashes(id)]));
  const archive = new H1Store({ directory: config.directory, bodyAccess: config.bodyAccess }), markdown = new H1MarkdownStore({ directory: join(config.directory, "markdown-references"), bodyAccess: config.bodyAccess });
  const eligible = (id: string): boolean => reviewedH1SourceEligible(hashes.get(id) ?? [], archive, markdown, id);
  let result: Record<string, any>;
  if (search) {
    const request = { query: input.query!, limit, maxBytes: maximum, ...(config.reportIds === "all-local" ? {} : { reportIds: config.reportIds }), isEligible: eligible };
    result = reader.search(request);
    if (methods) result = mergePrivateH1Cards(result, methods.search(request), request);
  }
  else if (method) {
    const reports = methods!.sourceReportIds(input.methodId!);
    if (!reports.length || reports.some(id => config.reportIds !== "all-local" && !config.reportIds.includes(id) || !eligible(id))) result = { status: "unavailable", reason: "current_source_requires_new_review" };
    else result = methods!.read({ reportId: reports[0], methodId: input.methodId!, ...(input.focus === undefined ? {} : { focus: input.focus }), ...(input.cursor === undefined ? {} : { cursor: input.cursor }), maxBytes: maximum });
  }
  else if (!eligible(reportId!)) result = { status: "unavailable", reason: "current_source_requires_new_review", reportId };
  else result = reader.read({ reportId: reportId!, section: "reviewed_report_0", ...(input.focus === undefined ? {} : { focus: input.focus }), ...(input.cursor === undefined ? {} : { cursor: input.cursor }), maxBytes: maximum });
  if (boundH1ReferenceFingerprint(config, reader) !== initial) invalid("reference inputs changed during operator inspection");
  if (Buffer.byteLength(JSON.stringify(result)) > maximum) invalid("reader result exceeded the serialized result byte budget");
  return envelope(mode, result.status === "unavailable" ? "unavailable" : "available", result, maximum, { referenceFingerprint: initial, bodyAccess: config.bodyAccess });
  });
}
