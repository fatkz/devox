import type { H1Config } from "./h1-config";
import { loadReviewedH1Bundle } from "./h1-reviewed-bundle";
import { ReviewedH1Reader } from "./h1-reviewed-reader";
import { H1Store } from "./h1-store";
import { H1MarkdownStore } from "./h1-markdown";
import { boundH1ReferenceFingerprint, reviewedH1SourceEligible } from "./h1-runtime";
import { canonicalStaging } from "./h1-staging-schema";
import { canonical } from "./skill-review";
import { sha256 } from "./paths";
import { join } from "node:path";

/** Host-only preflight metadata. No context is delivered and no shared DB is opened. */
export function privateH1MethodEnvironment(config: H1Config): { referenceFingerprint: string; methodContextDigest: string; methodCount: number } {
  if (!config.reviewedBundle || !config.methodIds?.length || config.bodyAccess !== "private-reference") throw new Error("Private H1 method comparison requires explicit selected admitted methods");
  const bundle = loadReviewedH1Bundle(config.reviewedBundle);
  return bundle.withReadOperation(() => {
  const reader = new ReviewedH1Reader({ ...config.reviewedBundle!, bodyAccess: config.bodyAccess, verifiedBundle: bundle });
  const fingerprint = boundH1ReferenceFingerprint(config, reader), hashes = reader.sourceHashIndex();
  const archive = new H1Store({ directory: config.directory }), markdown = new H1MarkdownStore({ directory: join(config.directory, "markdown-references") });
  const selected = [...config.methodIds!].sort().map(id => {
    const method = bundle.methods.get(id);
    if (!method) throw new Error("Selected private H1 method has not been admitted");
    if (method.sourceReportIds.some(reportId => config.reportIds !== "all-local" && !config.reportIds.includes(reportId) || !reviewedH1SourceEligible(hashes.get(reportId) ?? [], archive, markdown, reportId))) throw new Error("Private H1 method source scope or current revision is unavailable");
    return { methodId: id, methodSha256: sha256(canonicalStaging(method)), privateSkillSha256: sha256(bundle.privateSkill(id)) };
  });
  if (boundH1ReferenceFingerprint(config, reader) !== fingerprint) throw new Error("Private H1 comparison inputs changed during preflight");
  return { referenceFingerprint: fingerprint, methodContextDigest: sha256(canonical({ basis: "private-selected-methods-lazy-reference", selected })), methodCount: selected.length };
  });
}
