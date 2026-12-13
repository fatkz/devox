import { Database } from "bun:sqlite";
import { KnowledgeCatalog, type KnowledgeCatalogConfig } from "./knowledge";
import { inside, sha256 } from "./paths";

/** These are operator declarations, never observations inferred from a URL or model text. */
export const APPLICATION_FEATURES = ["object-identifiers", "privileged-functions", "multi-tenant", "field-authorization", "multi-step-workflow", "session-authentication"] as const;
export type ApplicationFeature = typeof APPLICATION_FEATURES[number];
export interface MethodPlanningInput {
  features: ApplicationFeature[];
  technologies?: string[];
  limit?: number;
}
export interface MethodRecommendation {
  skillId: string;
  slug: string;
  title: string;
  vulnClass: string;
  status: "reviewed" | "published";
  score: number;
  applicability: {
    basis: "operator-declared-features-and-stored-method-metadata";
    matchedFeatures: ApplicationFeature[];
    reasons: string[];
    compatibility: "not-established";
  };
  technologyHints: { declared: string[]; matchedStoredMetadata: string[]; basis: "metadata-hint-only-not-verified-compatibility" };
  provenance: { sourceIds: string[]; extractionIds: string[]; admissionTier: "human" | "reviewed"; humanVerified: boolean };
  contextDigest: string;
}
export interface MethodPlan {
  schemaVersion: 1;
  kind: "host-method-recommendations";
  profile: KnowledgeCatalogConfig["profile"];
  state: "disabled" | "ready" | "no-match";
  declaration: { evidenceBasis: "operator-declared-not-observed"; features: ApplicationFeature[]; technologies: string[] };
  recommendationsOnly: true;
  selectedForExecution: false;
  modelOrTargetCalls: 0;
  admissionTier: "human" | "reviewed";
  recommendations: MethodRecommendation[];
  recommendedSkillIds: string[];
  recommendedContextDigest: string | null;
  scan: { scope: "explicit-skill-list" | "loadable-status-catalog"; considered: number; admissionRejected: number; withoutFeatureMatch: number; omittedByLimit: number; truncated: boolean };
  limitations: string[];
}

const MAX_SCAN = 1000;
const MAX_LIMIT = 12;
const FEATURE_MATCHERS: Record<ApplicationFeature, RegExp> = {
  "object-identifiers": /\b(?:bola|idor|object[- ]level|object references?|object identifiers?)\b/i,
  "privileged-functions": /\b(?:bfla|function[- ]level|privileged|administrative|role[- ]based)\b/i,
  "multi-tenant": /\b(?:cross[- ]tenant|multi[- ]tenant|tenant isolation)\b/i,
  "field-authorization": /\b(?:field[- ]level|bopla|property[- ]level)\b/i,
  "multi-step-workflow": /\b(?:multi[- ]step|workflow|sequence|prerequisites?)\b/i,
  "session-authentication": /\b(?:authentication|sessions?|login|credentials?|reauthentication)\b/i,
};
interface CandidateRow {
  skill_id: string;
  skill_slug: string;
  title: string;
  vuln_class: string;
  status: "reviewed" | "published";
  applicability_preconditions: string;
  discovery_and_test_steps_md: string;
  supporting_extraction_ids_json: string;
}

function declarations(input: MethodPlanningInput): MethodPlan["declaration"] {
  if (!input || !Array.isArray(input.features) || !input.features.length || input.features.length > APPLICATION_FEATURES.length || input.features.some(feature => !APPLICATION_FEATURES.includes(feature))) throw new Error("Method planning requires supported operator-declared application features");
  if (input.technologies !== undefined && (!Array.isArray(input.technologies) || input.technologies.length > 16)) throw new Error("Technology hints must be a bounded list");
  const technologies = (input.technologies ?? []).map(value => {
    if (typeof value !== "string" || !/^[\p{L}\p{N}][\p{L}\p{N} ._+/#:-]{0,63}$/u.test(value.trim())) throw new Error("Invalid technology hint");
    return value.normalize("NFKC").trim().replace(/\s+/g, " ");
  });
  return { evidenceBasis: "operator-declared-not-observed", features: [...new Set(input.features)], technologies: [...new Set(technologies)] };
}
function dataVersion(db: Database): number {
  return Number((db.query("PRAGMA data_version").get() as { data_version: number }).data_version);
}
function ids(value: string): string[] {
  const parsed: unknown = JSON.parse(value);
  if (!Array.isArray(parsed) || !parsed.length || parsed.some(id => typeof id !== "string" || !id || id.length > 256 || /[\x00-\x1f\x7f]/.test(id))) throw new Error("Malformed method provenance");
  return [...new Set(parsed as string[])];
}
function technologyMatches(hints: string[], values: string[]): string[] {
  const stated = values.filter(value => value && !/not stated|unspecified|unknown|not specified/i.test(value));
  return hints.filter(hint => {
    const escaped = hint.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const pattern = new RegExp(`(?:^|[^\\p{L}\\p{N}])${escaped}(?:$|[^\\p{L}\\p{N}])`, "iu");
    return stated.some(value => pattern.test(value.normalize("NFKC")));
  });
}

/**
 * Read-only host planning. Recommendations never change config, publish a
 * skill, grant a tool, carry model instructions or establish target coverage.
 * Actual runtime must re-admit explicitly chosen methods before using them.
 */
export function planMethods(config: KnowledgeCatalogConfig, input: MethodPlanningInput): MethodPlan {
  const declaration = declarations(input);
  const limit = input.limit ?? 5;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_LIMIT) throw new Error(`Method recommendation limit must be 1..${MAX_LIMIT}`);
  // Constructor validates profile/path/tier without opening the catalog.
  const validation = new KnowledgeCatalog({ ...config, skillIds: [] });
  validation.close();
  if (!Array.isArray(config.skillIds) || config.skillIds.length > 64 || config.skillIds.some(id => typeof id !== "string" || !id.trim() || id.length > 256)) throw new Error("Invalid explicit method candidate list");
  const requested = [...new Set(config.skillIds)];
  const tier = config.skillVerification ?? "human";
  const result: MethodPlan = { schemaVersion: 1, kind: "host-method-recommendations", profile: config.profile, state: "no-match", declaration,
    recommendationsOnly: true, selectedForExecution: false, modelOrTargetCalls: 0, admissionTier: tier, recommendations: [], recommendedSkillIds: [], recommendedContextDigest: null,
    scan: { scope: requested.length ? "explicit-skill-list" : "loadable-status-catalog", considered: 0, admissionRejected: 0, withoutFeatureMatch: 0, omittedByLimit: 0, truncated: false },
    limitations: [
      "Application features and technology hints are operator declarations, not observed target evidence.",
      "Ranking is a deterministic metadata heuristic, not validated applicability, model discovery, coverage or evidence of a vulnerability.",
      "Technology metadata is only an association hint; affected product versions and compatibility are not established.",
      "Recommendations do not load method text into a model, change the run profile or configuration, publish content, or grant tools.",
      "Admission and context hashes describe planning time; runtime must recheck the current knowledge policy and explicitly selected skills.",
    ] };
  if (config.profile === "baseline") { result.state = "disabled"; return result; }

  const db = new Database(inside(config.knowledgeDb), { readonly: true });
  try {
    db.exec("PRAGMA query_only=ON; PRAGMA busy_timeout=5000");
    const version = dataVersion(db);
    const placeholders = requested.map(() => "?").join(",");
    const filter = requested.length ? `(skill_id IN (${placeholders}) OR skill_slug IN (${placeholders}))` : "status IN ('reviewed','published')";
    const rows = db.query(`SELECT skill_id,skill_slug,title,vuln_class,status,applicability_preconditions,discovery_and_test_steps_md,supporting_extraction_ids_json
      FROM omp_skills WHERE ${filter} ORDER BY skill_id LIMIT ?`).all(...requested, ...requested, MAX_SCAN + 1) as CandidateRow[];
    result.scan.truncated = rows.length > MAX_SCAN;
    for (const row of rows.slice(0, MAX_SCAN)) {
      result.scan.considered++;
      let context: string;
      let extractionIds: string[];
      let provenance: { source_id: string; verified_by_human: number; target_technology: string | null }[];
      const catalog = new KnowledgeCatalog({ ...config, profile: "skill-rag", skillIds: [row.skill_id] });
      try {
        // The existing reader, not this ranker, owns safety/review admission.
        context = catalog.skillContext();
        extractionIds = ids(row.supporting_extraction_ids_json);
        const parameters = extractionIds.map(() => "?").join(",");
        provenance = db.query(`SELECT source_id,verified_by_human,target_technology FROM knowledge_extractions WHERE extraction_id IN (${parameters}) ORDER BY extraction_id`).all(...extractionIds) as typeof provenance;
        if (provenance.length !== extractionIds.length) throw new Error("Incomplete method provenance");
      } catch { result.scan.admissionRejected++; continue; }
      finally { catalog.close(); }
      const heading = `${row.title}\n${row.vuln_class}`;
      const body = `${row.applicability_preconditions}\n${row.discovery_and_test_steps_md}`;
      const matchedFeatures = declaration.features.filter(feature => FEATURE_MATCHERS[feature].test(heading) || FEATURE_MATCHERS[feature].test(body));
      if (!matchedFeatures.length) { result.scan.withoutFeatureMatch++; continue; }
      const matchedTechnologies = technologyMatches(declaration.technologies, provenance.map(value => value.target_technology ?? ""));
      const score = matchedFeatures.reduce((total, feature) => total + (FEATURE_MATCHERS[feature].test(heading) ? 3 : 1), 0) + matchedTechnologies.length;
      result.recommendations.push({ skillId: row.skill_id, slug: row.skill_slug, title: row.title, vulnClass: row.vuln_class, status: row.status, score,
        applicability: { basis: "operator-declared-features-and-stored-method-metadata", matchedFeatures,
          reasons: matchedFeatures.map(feature => `Declared feature '${feature}' matches stored reviewed method ${FEATURE_MATCHERS[feature].test(heading) ? "title/class" : "applicability/procedure"}; applicability still needs target evidence.`), compatibility: "not-established" },
        technologyHints: { declared: declaration.technologies, matchedStoredMetadata: matchedTechnologies, basis: "metadata-hint-only-not-verified-compatibility" },
        provenance: { sourceIds: [...new Set(provenance.map(value => value.source_id))].sort(), extractionIds, admissionTier: tier, humanVerified: provenance.every(value => Number(value.verified_by_human) === 1) },
        contextDigest: sha256(context) });
    }
    result.recommendations.sort((a, b) => b.score - a.score || (a.skillId < b.skillId ? -1 : a.skillId > b.skillId ? 1 : 0));
    result.scan.omittedByLimit = Math.max(0, result.recommendations.length - limit);
    result.recommendations = result.recommendations.slice(0, limit);
    result.recommendedSkillIds = result.recommendations.map(value => value.skillId);
    if (result.recommendations.length) {
      // Re-admit the final ordered set; the digest is of the exact full context
      // the existing reader would give that explicit selection, never a summary.
      const catalog = new KnowledgeCatalog({ ...config, profile: "skill-rag", skillIds: result.recommendedSkillIds });
      try {
        const context = catalog.skillContext();
        if (catalog.skillContext() !== context) throw new Error("Method review context changed during planning");
        result.recommendedContextDigest = sha256(context);
      } finally { catalog.close(); }
      for (const recommendation of result.recommendations) {
        const single = new KnowledgeCatalog({ ...config, profile: "skill-rag", skillIds: [recommendation.skillId] });
        try { if (sha256(single.skillContext()) !== recommendation.contextDigest) throw new Error("Method review context changed during planning"); }
        finally { single.close(); }
      }
      result.state = "ready";
    }
    if (dataVersion(db) !== version) throw new Error("Knowledge database changed during method planning; retry from a fresh plan");
    return result;
  } finally { db.close(); }
}
