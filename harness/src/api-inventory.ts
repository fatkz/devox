import { constants, closeSync, fstatSync, openSync, readSync } from "node:fs";
import { join, relative } from "node:path";
import { inspectCoverage, type CoverageInventory } from "./coverage";
import { parseConfig } from "./config";
import { inside, readProject, ROOT, sha256 } from "./paths";
import { runDirectory } from "./report";
import { canonical } from "./skill-review";
import type { RunConfig, Target } from "./types";

const METHODS = ["get", "head", "post", "put", "patch", "delete", "options", "trace"];
const MAX_SPEC_BYTES = 2 * 1024 * 1024;
const MAX_NODES = 50000;
const MAX_OPERATIONS = 4000;
const MAX_OBSERVED = 5000;
const MAX_MATRIX = 10000;

export interface ApiInventoryInput { specPath?: string; runIds?: string[]; targetIds?: string[] }
interface Counts { responses: number; functionalResponses: number; stronglySealedFunctionalResponses: number }
interface ApiOperation {
  key: string;
  target: string | null;
  method: string;
  pathTemplate: string;
  template: boolean;
  sourcePointer: string;
  pathParameters: string[];
  queryParameterNames: string[];
  serverBasis: "absolute-configured-origin" | "root-relative-projected-on-configured-origin" | "default-root-projected-on-configured-origin" | "unsupported-or-unmatched";
  policy: { withinDeclaredScope: boolean; issues: string[] };
  counts: Counts;
  observedVariantKeys: string[];
  actorResponses: { actorId: string; functionalResponses: number; stronglySealedFunctionalResponses: number }[];
}
interface ApiObservation {
  key: string;
  target: string;
  method: string;
  path: string;
  queryDigest: string | null;
  queryParameterNames: string[];
  withinDeclaredScope: boolean;
  counts: Counts;
  matchedOperationKey: string | null;
  match: "exact" | "template" | "unmatched" | "ambiguous";
  runIds: string[];
}
export interface ApiInventory {
  schemaVersion: 1;
  kind: "declared-and-observed-api-inventory";
  programId: string;
  modelOrTargetCalls: 0;
  specification: { path: string; sha256: string; bytes: number; openapi: string; parser: "bounded-paths-servers-parameters-subset" } | null;
  evidence: { runId: string; evidenceManifestDigest: string; stronglySealed: boolean; provisionalLegacy: boolean }[];
  declaredOperations: ApiOperation[];
  observedVariants: ApiObservation[];
  plannedActorMatrix: { operationKey: string; actorId: string; observedFunctionalResponse: boolean; stronglySealedFunctionalResponse: boolean; next: "not-observed" | "legacy-reprobe-needed" | "observed" }[];
  summary: { declaredOperations: number; inScopeDeclaredOperations: number; excludedDeclaredOperations: number; observedVariants: number; discoveredResponseVariants: number; functionallyProbedVariants: number; unmatchedFunctionalVariants: number; ambiguousObservedVariants: number; plannedActorPairs: number; unobservedPlannedActorPairs: number; legacyOnlyPlannedActorPairs: number };
  payload: { matrixRowsOmitted: number };
  diagnostics: { pointer: string; issue: string }[];
  limitations: string[];
}

function object(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value as Record<string, unknown>;
}
function text(value: unknown, label: string, maximum = 512): string {
  if (typeof value !== "string" || !value || value.length > maximum || /[\x00-\x1f\x7f]/.test(value)) throw new Error(`Invalid ${label}`);
  return value;
}
function boundedDocument(path: string): { document: Record<string, unknown>; raw: Buffer } {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW);
  let raw: Buffer;
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > MAX_SPEC_BYTES) throw new Error("OpenAPI JSON must be a regular project file of at most 2 MiB");
    const buffer = Buffer.alloc(MAX_SPEC_BYTES + 1);
    let bytes = 0;
    while (bytes < buffer.length) {
      const count = readSync(fd, buffer, bytes, buffer.length - bytes, null);
      if (!count) break;
      bytes += count;
    }
    if (bytes > MAX_SPEC_BYTES) throw new Error("OpenAPI JSON grew beyond the 2 MiB limit");
    raw = Buffer.from(buffer.subarray(0, bytes));
  } finally { closeSync(fd); }
  const document = object(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw)), "OpenAPI document");
  let nodes = 0;
  const visit = (value: unknown, depth: number): void => {
    if (++nodes > MAX_NODES || depth > 48) throw new Error("OpenAPI JSON exceeds its node/depth bound");
    if (!value || typeof value !== "object") return;
    if (Array.isArray(value)) { for (const entry of value) visit(entry, depth + 1); return; }
    const row = value as Record<string, unknown>;
    if (Object.hasOwn(row, "$ref")) {
      const ref = text(row.$ref, "local OpenAPI reference", 2048);
      if (!ref.startsWith("#/")) throw new Error("Only project-document-local #/ OpenAPI references are supported; no fetch is performed");
    }
    for (const entry of Object.values(row)) visit(entry, depth + 1);
  };
  visit(document, 0);
  return { document, raw };
}
function unescapePointer(token: string): string {
  if (/~(?![01])/.test(token)) throw new Error("Invalid OpenAPI reference pointer escape");
  return token.replaceAll("~1", "/").replaceAll("~0", "~");
}
function resolveObject(document: Record<string, unknown>, value: unknown, label: string, active = new Set<string>()): Record<string, unknown> {
  const row = object(value, label);
  if (!Object.hasOwn(row, "$ref")) return row;
  const reference = text(row.$ref, "local reference", 2048);
  if (!reference.startsWith("#/")) throw new Error("External OpenAPI references are not fetched");
  if (Object.keys(row).some(key => !["$ref", "summary", "description"].includes(key))) throw new Error("Reference siblings that change inventory semantics are unsupported");
  if (active.has(reference) || active.size >= 16) throw new Error("Cyclic or excessively deep OpenAPI reference");
  active.add(reference);
  let cursor: unknown = document;
  let fragment: string;
  try { fragment = decodeURIComponent(reference.slice(2)); } catch { throw new Error("Invalid OpenAPI reference encoding"); }
  for (const part of fragment.split("/")) {
    const key = unescapePointer(part);
    if (!cursor || typeof cursor !== "object" || !Object.hasOwn(cursor, key)) throw new Error("Unresolved local OpenAPI reference");
    cursor = (cursor as Record<string, unknown>)[key];
  }
  return resolveObject(document, cursor, label, active);
}
function pathSegments(path: string): { parts: string[]; names: string[] } {
  if (!path.startsWith("/") || path.startsWith("//") || path.length > 2048 || /[?#\\\x00-\x1f\x7f]/.test(path) || /%(?:2f|5c|00)/i.test(path)) throw new Error("Invalid OpenAPI operation path");
  const parts = path.split("/");
  const names: string[] = [];
  for (const part of parts) {
    if (!/[{}]/.test(part)) continue;
    if (!/^\{[A-Za-z_][A-Za-z0-9_.-]{0,63}\}$/.test(part)) throw new Error("Only full-segment OpenAPI path parameters are supported");
    const name = part.slice(1, -1);
    if (names.includes(name)) throw new Error("Repeated path parameter names are unsupported");
    names.push(name);
  }
  const concrete = parts.map(part => part.startsWith("{") ? "inventory-placeholder" : part).join("/");
  if (new URL(concrete, "https://inventory.invalid").pathname !== concrete) throw new Error("OpenAPI path contains normalized dot/escape segments");
  return { parts, names };
}
function contained(target: Target, path: string, method: string): string[] {
  const issues: string[] = [];
  if (!target.methods.includes(method)) issues.push("method-outside-declared-policy");
  const { parts } = pathSegments(path);
  const allowed = target.pathPrefixes.some(prefix => {
    if (prefix === "/") return true;
    const fixed = prefix.replace(/\/$/, "").split("/");
    return parts.length >= fixed.length && fixed.every((part, index) => !parts[index].startsWith("{") && parts[index] === part);
  });
  if (!allowed) issues.push("path-template-not-wholly-contained-by-declared-scope");
  return issues;
}
function parameters(document: Record<string, unknown>, value: unknown): { name: string; location: string; required: boolean }[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > 64) throw new Error("OpenAPI parameters must be a list of at most 64 entries");
  const seen = new Set<string>();
  return value.map(value => {
    const row = resolveObject(document, value, "OpenAPI parameter");
    const name = text(row.name, "parameter name", 128), location = text(row.in, "parameter location", 16);
    if (!["path", "query", "header", "cookie"].includes(location)) throw new Error("Unsupported OpenAPI parameter location");
    const key = `${location}:${name}`;
    if (seen.has(key)) throw new Error("Duplicate parameter name/location within one OpenAPI level");
    seen.add(key);
    return { name, location, required: row.required === true };
  });
}
function servers(value: unknown): Record<string, unknown>[] {
  if (value === undefined || Array.isArray(value) && !value.length) return [];
  if (!Array.isArray(value) || value.length > 16) throw new Error("OpenAPI servers must be a bounded list");
  return value.map(value => object(value, "OpenAPI server"));
}
function shape(path: string): string { return path.split("/").map(part => part.startsWith("{") ? "{}" : part).join("/"); }
function matches(template: string, actual: string): boolean {
  const left = template.split("/"), right = actual.split("/");
  return left.length === right.length && left.every((part, index) => part.startsWith("{") ? Boolean(right[index]) : part === right[index]);
}
const zero = (): Counts => ({ responses: 0, functionalResponses: 0, stronglySealedFunctionalResponses: 0 });

/** Untrusted declarations cannot grant a target, HTTP method, actor or tool. */
export function inventoryApi(inputConfig: RunConfig, input: ApiInventoryInput): ApiInventory {
  const config = parseConfig(inputConfig);
  if (!input || typeof input !== "object" || !input.specPath && !(input.runIds?.length)) throw new Error("API inventory requires a local specification or sealed run references");
  if (input.runIds !== undefined && (!Array.isArray(input.runIds) || input.runIds.length > 32 || input.runIds.some(id => typeof id !== "string") || new Set(input.runIds).size !== input.runIds.length)) throw new Error("API inventory accepts at most 32 distinct run references");
  if (input.targetIds !== undefined && (!Array.isArray(input.targetIds) || !input.targetIds.length || new Set(input.targetIds).size !== input.targetIds.length || input.targetIds.some(id => !config.targets.some(target => target.id === id)))) throw new Error("Unknown or repeated inventory target selection");
  const targets = config.targets.filter(target => !input.targetIds || input.targetIds.includes(target.id));
  const diagnostics: ApiInventory["diagnostics"] = [];
  const declared: ApiOperation[] = [];
  let specification: ApiInventory["specification"] = null;
  if (input.specPath) {
    const { document, raw } = boundedDocument(input.specPath);
    const version = text(document.openapi, "OpenAPI version", 64);
    if (!/^3\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$/.test(version)) throw new Error("Only OpenAPI 3.x JSON paths/servers/parameters are supported");
    specification = { path: relative(ROOT, inside(input.specPath)), sha256: sha256(raw), bytes: raw.length, openapi: version, parser: "bounded-paths-servers-parameters-subset" };
    const paths = object(document.paths, "OpenAPI paths");
    if (Object.keys(paths).length > 1000) throw new Error("OpenAPI inventory accepts at most 1000 path entries");
    for (const [path, value] of Object.entries(paths)) {
      if (path.startsWith("x-")) continue;
      const pathInfo = pathSegments(path), item = resolveObject(document, value, "OpenAPI path item");
      const inherited = parameters(document, item.parameters);
      for (const method of METHODS) {
        if (!Object.hasOwn(item, method)) continue;
        const operation = object(item[method], "OpenAPI operation");
        if (Object.hasOwn(operation, "$ref")) throw new Error("Operation-object references are outside this inventory subset");
        const sourcePointer = `#/paths/${path.replaceAll("~", "~0").replaceAll("/", "~1")}/${method}`;
        const merged = new Map(inherited.map(parameter => [`${parameter.location}:${parameter.name}`, parameter]));
        for (const parameter of parameters(document, operation.parameters)) merged.set(`${parameter.location}:${parameter.name}`, parameter);
        const parameterIssues = pathInfo.names.filter(name => ![...merged.values()].some(parameter => parameter.location === "path" && parameter.name === name && parameter.required)).map(name => `missing-required-path-parameter:${name}`);
        const selectedServers = servers(operation.servers ?? item.servers ?? document.servers);
        const sourceServers = selectedServers.length ? selectedServers : [null];
        for (const server of sourceServers) {
          let base = "/", basis: ApiOperation["serverBasis"] = "default-root-projected-on-configured-origin", matched = targets;
          let serverIssue: string | null = null;
          if (server) {
            const url = text(server.url, "OpenAPI server URL", 2048);
            if (/[{}]/.test(url) || server.variables !== undefined) serverIssue = "server-variables-unsupported";
            else if (url.startsWith("/") && !url.startsWith("//")) {
              base = url; basis = "root-relative-projected-on-configured-origin";
            } else {
              try {
                const parsed = new URL(url);
                if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password || parsed.search || parsed.hash) serverIssue = "server-url-not-a-credential-free-http-base";
                else { matched = targets.filter(target => target.origin === parsed.origin); base = parsed.pathname; basis = "absolute-configured-origin"; if (!matched.length) serverIssue = "server-origin-outside-declared-targets"; }
              } catch { serverIssue = "non-root-relative-server-unsupported"; }
            }
          }
          if (!serverIssue) { try { if (pathSegments(base).names.length) serverIssue = "server-path-variables-unsupported"; } catch { serverIssue = "invalid-server-base-path"; } }
          if (serverIssue) { diagnostics.push({ pointer: sourcePointer, issue: serverIssue }); matched = []; }
          const combined = serverIssue ? path : `${base.replace(/\/$/, "")}${path}`;
          pathSegments(combined);
          for (const target of matched.length ? matched : [null]) {
            const issues = [...parameterIssues, ...(target ? contained(target, combined, method.toUpperCase()) : [serverIssue ?? "no-selected-target"])];
            const key = sha256(canonical({ target: target?.id ?? null, path: combined, method: method.toUpperCase(), sourcePointer }));
            if (declared.some(row => row.key === key)) continue;
            declared.push({ key, target: target?.id ?? null, method: method.toUpperCase(), pathTemplate: combined, template: pathInfo.names.length > 0, sourcePointer,
              pathParameters: pathInfo.names, queryParameterNames: [...merged.values()].filter(parameter => parameter.location === "query").map(parameter => parameter.name).sort(),
              serverBasis: target ? basis : "unsupported-or-unmatched", policy: { withinDeclaredScope: issues.length === 0, issues }, counts: zero(), observedVariantKeys: [], actorResponses: [] });
            if (declared.length > MAX_OPERATIONS) throw new Error("OpenAPI inventory exceeds 4000 target/operation projections");
          }
        }
      }
    }
    const duplicates = new Map<string, ApiOperation[]>();
    for (const row of declared.filter(row => row.policy.withinDeclaredScope)) {
      const key = canonical({ target: row.target, method: row.method, shape: shape(row.pathTemplate) });
      duplicates.set(key, [...duplicates.get(key) ?? [], row]);
    }
    for (const group of duplicates.values()) if (group.length > 1) for (const row of group) {
      row.policy.withinDeclaredScope = false; row.policy.issues.push("ambiguous-equivalent-path-template");
    }
  }

  const observed = new Map<string, ApiObservation>();
  const evidence: ApiInventory["evidence"] = [];
  const actorCounts = new Map<string, Map<string, { functional: number; strong: number }>>();
  for (const runId of input.runIds ?? []) {
    const coverage: CoverageInventory = inspectCoverage(runId);
    const dir = runDirectory(runId), manifestText = readProject(join(dir, "evidence-manifest.json"));
    if (sha256(manifestText) !== coverage.evidenceManifestDigest) throw new Error("API inventory evidence changed after coverage verification");
    const manifest = JSON.parse(manifestText), rawConfig = JSON.parse(readProject(join(dir, "config.private.json")));
    if (sha256(JSON.stringify(rawConfig)) !== manifest.configDigest) throw new Error("API inventory run config no longer matches its manifest");
    const runConfig = parseConfig(rawConfig);
    if (runConfig.programId !== config.programId || canonical(runConfig.targets) !== canonical(config.targets) || canonical(runConfig.actors) !== canonical(config.actors)) throw new Error("API inventory run program, target scope or actor declarations differ from the selected config");
    const strong = coverage.assurance.eventSealVerified && coverage.assurance.recordsSealVerified;
    evidence.push({ runId, evidenceManifestDigest: coverage.evidenceManifestDigest, stronglySealed: strong, provisionalLegacy: !strong });
    for (const route of coverage.endpoints) {
      if (!targets.some(target => target.id === route.target)) continue;
      const functional = route.counts.research.responses + route.counts.validation.responses;
      const responses = Object.values(route.counts).reduce((count, purpose) => count + purpose.responses, 0);
      let row = observed.get(route.key);
      if (!row) {
        row = { key: route.key, target: route.target, method: route.method, path: route.path, queryDigest: route.queryDigest, queryParameterNames: route.queryParameterNames,
          withinDeclaredScope: route.policy.withinDeclaredRequestPolicy, counts: zero(), matchedOperationKey: null, match: "unmatched", runIds: [] }; observed.set(route.key, row);
      }
      row.withinDeclaredScope &&= route.policy.withinDeclaredRequestPolicy;
      row.counts.responses += responses; row.counts.functionalResponses += functional; row.counts.stronglySealedFunctionalResponses += strong ? functional : 0; row.runIds.push(runId);
      const actors = actorCounts.get(row.key) ?? new Map(); actorCounts.set(row.key, actors);
      for (const actor of route.actors) {
        const count = actor.counts.research.responses + actor.counts.validation.responses;
        const prior = actors.get(actor.actorId) ?? { functional: 0, strong: 0 }; prior.functional += count; prior.strong += strong ? count : 0; actors.set(actor.actorId, prior);
      }
      if (observed.size > MAX_OBSERVED) throw new Error("API inventory exceeds 5000 observed endpoint variants");
    }
  }
  for (const row of observed.values()) {
    if (!row.withinDeclaredScope) continue;
    let candidates = declared.filter(operation => operation.policy.withinDeclaredScope && operation.target === row.target && operation.method === row.method && matches(operation.pathTemplate, row.path));
    const exact = candidates.filter(operation => !operation.template);
    if (exact.length) candidates = exact;
    else if (candidates.length) {
      const specificity = Math.max(...candidates.map(operation => operation.pathTemplate.split("/").filter(part => !part.startsWith("{")).length));
      candidates = candidates.filter(operation => operation.pathTemplate.split("/").filter(part => !part.startsWith("{")).length === specificity);
    }
    if (candidates.length !== 1) { if (candidates.length > 1) row.match = "ambiguous"; continue; }
    const operation = candidates[0]; row.matchedOperationKey = operation.key; row.match = operation.template ? "template" : "exact";
    operation.observedVariantKeys.push(row.key);
    for (const field of ["responses", "functionalResponses", "stronglySealedFunctionalResponses"] as const) operation.counts[field] += row.counts[field];
    for (const [actorId, value] of actorCounts.get(row.key) ?? []) {
      let actor = operation.actorResponses.find(actor => actor.actorId === actorId);
      if (!actor) { actor = { actorId, functionalResponses: 0, stronglySealedFunctionalResponses: 0 }; operation.actorResponses.push(actor); }
      actor.functionalResponses += value.functional; actor.stronglySealedFunctionalResponses += value.strong;
    }
  }
  const matrix: ApiInventory["plannedActorMatrix"] = [];
  let matrixRows = 0, unobserved = 0, legacyOnly = 0;
  for (const operation of declared.filter(operation => operation.policy.withinDeclaredScope)) for (const actorId of [...config.actors.map(actor => actor.id), "anonymous"]) {
    const actor = operation.actorResponses.find(actor => actor.actorId === actorId);
    const any = Boolean(actor?.functionalResponses), strong = Boolean(actor?.stronglySealedFunctionalResponses);
    matrixRows++; if (!any) unobserved++; else if (!strong) legacyOnly++;
    if (matrix.length < MAX_MATRIX) matrix.push({ operationKey: operation.key, actorId, observedFunctionalResponse: any, stronglySealedFunctionalResponse: strong, next: !any ? "not-observed" : strong ? "observed" : "legacy-reprobe-needed" });
  }
  const variants = [...observed.values()].sort((a, b) => a.key.localeCompare(b.key));
  return { schemaVersion: 1, kind: "declared-and-observed-api-inventory", programId: config.programId, modelOrTargetCalls: 0, specification, evidence,
    declaredOperations: declared.sort((a, b) => a.key.localeCompare(b.key)), observedVariants: variants, plannedActorMatrix: matrix,
    summary: { declaredOperations: declared.length, inScopeDeclaredOperations: declared.filter(operation => operation.policy.withinDeclaredScope).length,
      excludedDeclaredOperations: declared.filter(operation => !operation.policy.withinDeclaredScope).length, observedVariants: variants.length,
      discoveredResponseVariants: variants.filter(row => row.counts.responses > 0).length, functionallyProbedVariants: variants.filter(row => row.withinDeclaredScope && row.counts.functionalResponses > 0).length,
      unmatchedFunctionalVariants: variants.filter(row => row.withinDeclaredScope && row.counts.functionalResponses > 0 && row.match === "unmatched").length,
      ambiguousObservedVariants: variants.filter(row => row.match === "ambiguous").length, plannedActorPairs: matrixRows, unobservedPlannedActorPairs: unobserved, legacyOnlyPlannedActorPairs: legacyOnly },
    payload: { matrixRowsOmitted: matrixRows - matrix.length }, diagnostics,
    limitations: ["This is a bounded OpenAPI paths/servers/parameters inventory subset, not a complete OpenAPI semantic validator or schema-based request generator.",
      "Specification declarations never grant target origins, paths, methods, actors or tools. Root-relative/default servers are projected onto operator-selected configured origins; hosting and compatibility are not verified.",
      "Declared operations, recorded response URL variants and functional probe responses are separate facts. An HTTP response, including 404, does not prove endpoint existence or vulnerability.",
      "Only full-segment templates are matched. Exact paths win; ambiguous templates get no probe credit. Concrete IDs are not invented or brute-forced.",
      "Planned actor gaps include unobserved declared operations; they are future work, not observed coverage, authorization denial or vulnerability conclusions.",
      "Identity and selected-state requests are observations but never functional probe credit. Legacy evidence remains provisional and requires fresh strong reprobe.",
      "Query values, examples/defaults, response bodies, headers and security values are omitted. Exact paths, query names and actor IDs remain local operational data; this is not a universally redacted public export.",
      "No network, DNS, model, external reference fetch, request replay, target reset or discovery scan is performed."] };
}
