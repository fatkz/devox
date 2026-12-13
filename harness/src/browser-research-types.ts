import type { BrowserHeader, BrowserSnapshot, BrowserTraffic } from "./browser-session";
import type { RequestSpec } from "./types";

export interface BrowserResearchConfig { schemaVersion: 1 }
export interface BrowserControl { name: string; request: RequestSpec; expectStatus: number[] }
export interface BrowserExecutionRecipe {
  schemaVersion: 1;
  parameter: string;
  settleMs: number;
  probeStatus: number[];
  positive: BrowserControl[];
  fixed: BrowserControl[];
  negative: BrowserControl[];
}
export interface BrowserCaseSpec {
  kind: "browser-execution";
  id: string;
  vulnClass: string;
  invariant: string;
  matchPath: string;
  probe: RequestSpec;
  browser: BrowserExecutionRecipe;
}
export interface BrowserChallenge { slot: string; nonce: string }
export type BrowserArm = "positive" | "probe" | "fixed" | "negative";
export interface BrowserConditions {
  caseId: string;
  caseRevision: number;
  arm: BrowserArm;
  index: number;
  recipeSha256: string;
  challenge: BrowserChallenge;
}
export interface BrowserReceiptEvidence {
  operationId: string;
  sessionId: string;
  requestId: string;
  resourceType: string;
  navigation: boolean;
  requestBody: { path: string | null; sha256: string; bytes: number; storedVerbatim: boolean };
  requestHeaders: { values: Record<string, string>; sha256: string; storedVerbatim: boolean };
  response?: {
    bodySha256: string;
    bodyBytes: number;
    bodyStoredVerbatim: boolean;
    headers: BrowserHeader[];
    headersSha256: string;
    headersStoredVerbatim: boolean;
    textDecoded: boolean;
    framing: "fetch-fulfill-filter-v1";
  };
}
export interface BrowserOperation {
  schemaVersion: 1;
  id: string;
  sessionId: string;
  runId: string;
  generation: number;
  role: "researcher" | "validator";
  phase: string;
  target: string;
  actor: string;
  operation: "navigate-and-snapshot";
  path: string;
  requestedUrl: string;
  startedAt: string;
  finishedAt: string;
  browserVersion: string | null;
  conditions: BrowserConditions | null;
  navigationComplete: boolean;
  snapshotComplete: boolean;
  shutdownComplete: boolean;
  snapshotRedacted: boolean;
  snapshot: BrowserSnapshot | null;
  evidence: {
    traffic: BrowserTraffic[];
    unsupported: string[];
    eligibleAtObservation: boolean;
    stableThroughShutdown: boolean;
    completeness: "quiescent-operation-boundary-not-all-future-page-activity";
  };
  deliveryComplete: boolean;
  error: string | null;
}
export interface BrowserValidationEvidence { schemaVersion: 1; operationIds: string[] }
export interface BrowserTargetInput { target: string; actor: string; path: string }
