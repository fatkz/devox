import { attackPack } from "./attack-packs";

export const ENGAGEMENT_SCHEMA_VERSION = 1;

export interface EngagementEvidencePolicy {
  schemaVersion: 1;
  mode: "required-after-functional-observation";
  knowledgeLimit: number;
  hackeroneLimit: number;
  maxRouteBytes: number;
}

export interface EngagementConfig {
  schemaVersion: 1;
  id: string;
  revision: string;
  attackPackIds: string[];
  technologyHints: string[];
  maxUnits: number;
  evidence: EngagementEvidencePolicy;
}

function object(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value as Record<string, unknown>;
}

function identifier(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value) || value !== value.normalize("NFKC")) throw new Error(`${label} must be a canonical bounded identifier`);
  return value;
}

function boundedInteger(value: unknown, fallback: number, minimum: number, maximum: number, label: string): number {
  const result = value === undefined ? fallback : value;
  if (!Number.isSafeInteger(result) || Number(result) < minimum || Number(result) > maximum) throw new Error(`${label} must be an integer from ${minimum} to ${maximum}`);
  return Number(result);
}

export function parseEngagementConfig(value: unknown): EngagementConfig {
  const raw = object(value, "engagement");
  if (raw.schemaVersion !== ENGAGEMENT_SCHEMA_VERSION || Object.keys(raw).some(key => !["schemaVersion", "id", "revision", "attackPackIds", "technologyHints", "maxUnits", "evidence"].includes(key))) throw new Error("Unsupported engagement schema or fields");
  if (!Array.isArray(raw.attackPackIds) || !raw.attackPackIds.length || raw.attackPackIds.length > 32 || raw.attackPackIds.some(id => typeof id !== "string") || new Set(raw.attackPackIds).size !== raw.attackPackIds.length) throw new Error("engagement.attackPackIds requires 1–32 distinct registered ids");
  const attackPackIds = raw.attackPackIds.map(id => { attackPack(String(id)); return String(id); });
  const hints = raw.technologyHints ?? [];
  if (!Array.isArray(hints) || hints.length > 32 || hints.some(value => typeof value !== "string" || !value.trim() || value.length > 64 || /[\x00-\x1f\x7f]/.test(value)) || new Set(hints.map(value => String(value).toLowerCase())).size !== hints.length) throw new Error("engagement.technologyHints requires distinct bounded text values");
  const evidence = raw.evidence === undefined ? {} : object(raw.evidence, "engagement.evidence");
  if (Object.keys(evidence).some(key => !["schemaVersion", "mode", "knowledgeLimit", "hackeroneLimit", "maxRouteBytes"].includes(key)) || evidence.schemaVersion !== undefined && evidence.schemaVersion !== 1 || evidence.mode !== undefined && evidence.mode !== "required-after-functional-observation") throw new Error("Engagement evidence routing is mandatory and cannot be disabled");
  return {
    schemaVersion: 1,
    id: identifier(raw.id, "engagement.id"),
    revision: identifier(raw.revision, "engagement.revision"),
    attackPackIds,
    technologyHints: hints.map(value => String(value)),
    maxUnits: boundedInteger(raw.maxUnits, 64, 1, 128, "engagement.maxUnits"),
    evidence: {
      schemaVersion: 1,
      mode: "required-after-functional-observation",
      knowledgeLimit: boundedInteger(evidence.knowledgeLimit, 2, 1, 4, "engagement.evidence.knowledgeLimit"),
      hackeroneLimit: boundedInteger(evidence.hackeroneLimit, 2, 1, 4, "engagement.evidence.hackeroneLimit"),
      maxRouteBytes: boundedInteger(evidence.maxRouteBytes, 8192, 2048, 12000, "engagement.evidence.maxRouteBytes"),
    },
  };
}
