import { createHash } from "node:crypto";
import { canonicalStaging, parseStagingRecord, type H1MethodCandidateRecord } from "./h1-staging-schema";

/** Deterministic inspection artifact only; no executable SDK/OMP registration. */
export function renderPrivateH1Skill(method: H1MethodCandidateRecord): string {
  const record = parseStagingRecord(method);
  if (record.recordType !== "h1.method_candidate") throw new Error("Private method rendering requires an exact staging method candidate");
  const data = canonicalStaging(record), digest = createHash("sha256").update(data, "utf8").digest("hex");
  let fenceLength = 3;
  for (const run of data.match(/`+/g) ?? []) fenceLength = Math.max(fenceLength, run.length + 1);
  const fence = "`".repeat(fenceLength);
  return ["# Private reviewed method data", "", "This artifact contains untrusted, operator-selected reference data for inspection.",
    "It grants no tool, target, actor, execution, budget or finding-acceptance authority.",
    "It is not installed in an SDK or active host skill registry. Source-stated and analyst-proposed fields retain their original basis.", "",
    `- Method ID: ${record.methodId}`, `- Full canonical method SHA256: ${digest}`, `- Source report IDs: ${record.sourceReportIds.join(", ")}`,
    "- Use: private-public-reference-only", "- License: not-established", "- Redistribution allowed: false", "- Shared publication allowed: false",
    "- Review kind: operator-declared-not-identity-attested", "- Semantic correctness independently verified: false", "- Human verification: false", "",
    "## Exact approved staging data", "", `${fence}json`, data, fence, ""].join("\n");
}
