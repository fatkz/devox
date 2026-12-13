import type { WitnessSpec } from "./witness";
import type { VulnerabilityClassification } from "./taxonomy";
import type { WorkflowSpec } from "./workflow";
import type { LabResetContract } from "./lab-reset";
import type { SessionConfig } from "./session";
import type { BrowserCaseSpec, BrowserReceiptEvidence, BrowserResearchConfig, BrowserValidationEvidence } from "./browser-research-types";
import type { EngagementConfig } from "./engagement-contract";

export type Profile = "baseline" | "rag" | "skill-rag";
export type RunStatus = "running" | "completed" | "partial" | "failed";
export type Verdict = "confirmed" | "ruled_out" | "inconclusive";
export type Role = "researcher" | "validator";

export interface Target {
  id: string;
  origin: string;
  pathPrefixes: string[];
  methods: string[];
  allowLocal: boolean;
}
export interface Actor {
  id: string;
  userId: string;
  tenantId: string;
  role: string;
  tokenEnv?: string;
  session?: SessionConfig;
  identityPath: string;
  identityFields: { userId: string; tenantId: string; role: string };
}
export interface RequestSpec {
  target: string;
  actor: string;
  path: string;
  method?: string;
  body?: unknown;
  resourceBinding?: "independent-owned";
  reason?: string;
  witness?: Witness;
}
export interface ExpectedStep {
  name: string;
  request: RequestSpec;
  expectStatus: number[];
  expect?: Record<string, unknown>;
}
export interface TargetStateObservation extends ExpectedStep {
  fingerprintPointers: string[];
}
export interface TargetStateContract {
  schemaVersion: 1;
  id: string;
  revision: string;
  observations: TargetStateObservation[];
}
export type Witness = WitnessSpec;
export interface JsonCaseSpec {
  kind?: "http-json";
  id: string;
  vulnClass: string;
  invariant: string;
  positive: ExpectedStep[];
  before?: ExpectedStep[];
  probe: RequestSpec;
  observe?: RequestSpec;
  witness: Witness;
  negative: RequestSpec[];
  matchPath: string;
  workflow?: WorkflowSpec;
}
export type CaseSpec = JsonCaseSpec | BrowserCaseSpec;
export interface ModelBudget {
  maxRequests: number;
  maxOutputTokens: number;
  maxTotalTokens: number;
  maxCostUsd?: number;
  pricing?: { inputPerMillion: number; outputPerMillion: number };
}
export interface ModelConfig extends ModelBudget {
  backend?: "compatible-api";
  api?: "chat-completions" | "responses";
  id: string;
  baseUrl: string;
  apiKeyEnv?: string;
  reasoningEffort?: "low" | "medium" | "high";
  tokenLimitField?: "max_tokens" | "max_completion_tokens" | "max_output_tokens";
  timeoutSeconds: number;
}
export interface NativeCodexModelConfig extends ModelBudget {
  backend: "native-codex";
  provider: "openai-codex" | "anthropic";
  authProfileId: string;
  authAccountTag: string;
  id: string;
  timeoutSeconds: number;
  baseUrl?: never;
  apiKeyEnv?: never;
  pricing?: never;
  maxCostUsd?: never;
}
export interface ResearchInputPins {
  schemaVersion: 1;
  knowledgeDigest?: string;
  h1ReferenceFingerprint?: string;
  apiSpecSha256?: string;
}
export interface ConversationRunBinding {
  schemaVersion: 1;
  chatId: string;
  approvalId: string;
  authProfileId: string;
  approvedConfigDigest: string;
}
export function isNativeCodexModel(model: ModelConfig | NativeCodexModelConfig | undefined): model is NativeCodexModelConfig {
  return model?.backend === "native-codex";
}
export interface RunConfig {
  schemaVersion: 1;
  execution?: "offline-fixture";
  programId: string;
  profile: Profile;
  objective: string;
  targets: Target[];
  actors: Actor[];
  cases: CaseSpec[];
  rate: { globalRps: number; perHostRps: number };
  maxRequests: number;
  timeoutSeconds: number;
  model?: ModelConfig | NativeCodexModelConfig;
  inputPins?: ResearchInputPins;
  knowledgeDb: string;
  skillIds: string[];
  skillVerification?: "human" | "reviewed";
  targetState?: TargetStateContract;
  labReset?: LabResetContract;
  apiSpec?: string;
  hackerone?: import("./h1-config").H1Config;
  timeBudget?: import("./time-budget").TimeBudgetConfig;
  browser?: BrowserResearchConfig;
  engagement?: EngagementConfig;
}
export interface Receipt {
  id: string;
  runId: string;
  role: Role;
  phase: string;
  startedAt: string;
  finishedAt: string;
  request: RequestSpec;
  actor: { id: string; userId?: string; tenantId?: string; role?: string; generation: number; credentialTag?: string; identityReceiptId?: string };
  url: string;
  status: number | null;
  responseHeaders: Record<string, string>;
  bodyPath: string | null;
  bodySha256: string | null;
  body: string;
  error: string | null;
  representation: "node-http-body-not-packet-capture";
  redaction?: { kind: "session-lifecycle" | "session-response" | "ineligible-response" | "response-normalization"; rawBodyStored: boolean; operation?: "login" | "refresh" | "logout"; paths?: string[] };
  transport?: "injected-host-test";
  browser?: BrowserReceiptEvidence;
}
export interface Validation {
  id: string;
  caseId: string;
  caseRevision: number;
  leaseId: string;
  discoveredBy: string | null;
  validatedBy: string;
  verdict: Verdict;
  reason: string;
  receiptIds: string[];
  checks: Record<string, boolean>;
  timestamp: string;
  browser?: BrowserValidationEvidence;
}
export interface Proposal {
  vulnClass: string;
  target: string;
  path: string;
  actor: string;
  receiptIds: string[];
  description: string;
  classification?: VulnerabilityClassification;
}

export function pointer(value: unknown, path: string): unknown {
  if (path === "") return value;
  if (!path.startsWith("/") || path.length > 512) throw new Error("Invalid JSON pointer");
  let current: unknown = value;
  for (const key of path.slice(1).split("/").map(x => x.replaceAll("~1", "/").replaceAll("~0", "~"))) {
    if (current === null || typeof current !== "object" || !Object.hasOwn(current, key)) return undefined;
    if (Array.isArray(current) && (!/^(?:0|[1-9][0-9]*)$/.test(key) || !Number.isSafeInteger(Number(key)) || Number(key) >= current.length)) return undefined;
    current = (current as Record<string, unknown>)[key];
  }
  return current;
}
export function sameValue(left: unknown, right: unknown): boolean {
  return JSON.stringify(left) === JSON.stringify(right);
}
export function jsonBody(receipt: Receipt): unknown {
  if (receipt.error !== null) throw new Error(receipt.error);
  try { return JSON.parse(receipt.body); } catch { throw new Error("Expected a complete JSON response"); }
}
