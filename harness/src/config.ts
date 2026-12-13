import { inside, readProject } from "./paths";
import type { Actor, CaseSpec, ExpectedStep, ModelConfig, NativeCodexModelConfig, ResearchInputPins, Profile, RequestSpec, RunConfig, Target, TargetStateContract } from "./types";
import { parseWitness } from "./witness";
import { parseWorkflow, validateWorkflowControl, validateWorkflowWitness } from "./workflow";
import { parseLabReset, labResetRequestMinimum } from "./lab-reset";
import { parseSession } from "./session";
import { classifyVulnerability } from "./taxonomy";
import { parseH1Config } from "./h1-config";
import type { BrowserExecutionRecipe, BrowserResearchConfig } from "./browser-research-types";
import { parseEngagementConfig } from "./engagement-contract";

function object(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value as Record<string, unknown>;
}
function text(value: unknown, label: string): string {
  if (typeof value !== "string" || !value.trim()) throw new Error(`${label} must be nonempty text`);
  return value;
}
function number(value: unknown, fallback: number, label: string): number {
  const result = value === undefined ? fallback : value;
  if (typeof result !== "number" || !Number.isFinite(result) || result <= 0) throw new Error(`${label} must be positive`);
  return result;
}
function integer(value: unknown, fallback: number, label: string): number {
  const result = number(value, fallback, label);
  if (!Number.isSafeInteger(result)) throw new Error(`${label} must be a safe integer`);
  return result;
}
function price(value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) throw new Error("Model prices must be finite and nonnegative");
  return value;
}
function list(value: unknown, label: string): unknown[] {
  if (!Array.isArray(value)) throw new Error(`${label} must be an array`);
  return value;
}
function jsonPointer(value: unknown, label: string): string {
  const path = text(value, label);
  if (!path.startsWith("/") || path.length > 512 || /~(?![01])/.test(path)) throw new Error(`Invalid ${label}`);
  return path;
}
function requestSpec(value: unknown, targets: Target[], actors: Actor[]): RequestSpec {
  const raw = object(value, "request");
  const target = text(raw.target, "request target");
  const actor = text(raw.actor, "request actor");
  const path = text(raw.path, "request path");
  const method = text(raw.method ?? "GET", "request method").toUpperCase();
  if (!targets.some(t => t.id === target) || actor !== "anonymous" && !actors.some(a => a.id === actor)) throw new Error("Unknown request target or actor");
  if (!path.startsWith("/") || path.startsWith("//") || /[\\\x00-\x1f\x7f#]/.test(path)) throw new Error("Invalid request path");
  if (!/^[A-Z]+$/.test(method) || !targets.find(t => t.id === target)!.methods.includes(method)) throw new Error("Request method is outside declared policy");
  if ((method === "GET" || method === "HEAD") && raw.body !== undefined) throw new Error("GET/HEAD JSON bodies are not supported");
  return { target, actor, path, method, ...(raw.body === undefined ? {} : { body: raw.body }) };
}
function expectedStep(value: unknown, targets: Target[], actors: Actor[]): ExpectedStep {
  const raw = object(value, "expected step");
  const statuses = list(raw.expectStatus, "expectStatus").map(status => {
    if (!Number.isInteger(status) || Number(status) < 100 || Number(status) > 599) throw new Error("Invalid expected HTTP status");
    return Number(status);
  });
  if (!statuses.length) throw new Error("An expected step requires HTTP statuses");
  const expect = raw.expect === undefined ? undefined : object(raw.expect, "expected state");
  for (const path of Object.keys(expect ?? {})) jsonPointer(path, "expected state pointer");
  return { name: text(raw.name, "step name"), request: requestSpec(raw.request, targets, actors), expectStatus: statuses, expect };
}
function browserRecipe(value: unknown, targets: Target[], actors: Actor[], probe: RequestSpec): BrowserExecutionRecipe {
  const raw = object(value, "browser recipe");
  if (raw.schemaVersion !== 1 || Object.keys(raw).some(key => !["schemaVersion", "parameter", "settleMs", "probeStatus", "positive", "fixed", "negative"].includes(key))) throw new Error("Unsupported browser recipe");
  const parameter = text(raw.parameter, "browser injection parameter"), settleMs = raw.settleMs ?? 100;
  if (!/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(parameter)) throw new Error("Invalid browser injection parameter");
  if (!Number.isSafeInteger(settleMs) || Number(settleMs) < 0 || Number(settleMs) > 2000) throw new Error("Browser settleMs must be between 0 and 2000");
  const statuses = (value: unknown, label: string): number[] => {
    const result = list(value, label).map(value => { if (!Number.isInteger(value) || Number(value) < 200 || Number(value) > 499 || [204, 205, 304].includes(Number(value))) throw new Error("Browser document status must permit an actual HTML document"); return Number(value); });
    if (!result.length || new Set(result).size !== result.length) throw new Error("Browser document statuses must be nonempty and distinct");
    return result;
  };
  const paths = new Set([probe.path]);
  const controls = (value: unknown, label: string) => {
    const entries = list(value, label);
    if (entries.length < 1 || entries.length > 4) throw new Error("Browser cases require 1-4 controls of each kind");
    return entries.map(entry => {
      const step = object(entry, label);
      if (Object.keys(step).some(key => !["name", "request", "expectStatus"].includes(key))) throw new Error("Browser controls cannot contain JSON expectations or scripts");
      const request = requestSpec(step.request, targets, actors);
      if (request.method !== "GET" || request.body !== undefined || request.target !== probe.target || request.actor !== probe.actor || paths.has(request.path)) throw new Error("Browser controls require distinct GET paths under the probe actor/target");
      paths.add(request.path);
      return { name: text(step.name, "browser control name"), request, expectStatus: statuses(step.expectStatus, "browser control statuses") };
    });
  };
  if (probe.method !== "GET" || probe.body !== undefined) throw new Error("Browser execution probes require GET navigation");
  return { schemaVersion: 1, parameter, settleMs: Number(settleMs), probeStatus: statuses(raw.probeStatus, "browser probe statuses"), positive: controls(raw.positive, "browser positive controls"), fixed: controls(raw.fixed, "browser fixed controls"), negative: controls(raw.negative, "browser negative controls") };
}
export function parseConfig(value: unknown): RunConfig {
  const raw = object(value, "config");
  if (raw.schemaVersion !== 1) throw new Error("Unsupported RunConfig schemaVersion");
  const profile = raw.profile ?? "baseline";
  if (!["baseline", "rag", "skill-rag"].includes(String(profile))) throw new Error("Unknown experiment profile");
  if (raw.skillVerification !== undefined && !["human", "reviewed"].includes(String(raw.skillVerification))) throw new Error("Unknown skill verification tier");
  const targets: Target[] = list(raw.targets, "targets").map((entry, index) => {
    const target = object(entry, `target ${index}`);
    const url = new URL(text(target.origin, "target origin"));
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
      throw new Error("Target origin must be a credential-free HTTP(S) origin");
    }
    return {
      id: text(target.id, "target id"), origin: url.origin,
      pathPrefixes: list(target.pathPrefixes, "pathPrefixes").map(x => {
        const path = text(x, "path prefix");
        if (!path.startsWith("/") || /[?#\\\x00-\x1f\x7f]/.test(path) || path.startsWith("//") || /%(?:2f|5c|00)/i.test(path) || new URL(path, url).pathname !== path) throw new Error("Invalid scope path prefix");
        return path;
      }),
      methods: list(target.methods, "methods").map(x => {
        const method = text(x, "method").toUpperCase();
        if (!["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].includes(method)) throw new Error("Unsupported HTTP-JSON method");
        return method;
      }),
      allowLocal: target.allowLocal === true,
    };
  });
  if (!targets.length || targets.some(t => !t.pathPrefixes.length || !t.methods.length)) throw new Error("Empty scope is denied");
  const actors: Actor[] = list(raw.actors, "actors").map(entry => {
    const actor = object(entry, "actor");
    const fields = object(actor.identityFields, "identityFields");
    const session = actor.session === undefined ? undefined : parseSession(actor.session, { actorId: text(actor.id, "actor id"), targets });
    const tokenEnv = actor.tokenEnv === undefined && session ? undefined : text(actor.tokenEnv, "tokenEnv");
    if (session && tokenEnv) throw new Error("Choose either a dedicated actor token or a session lifecycle");
    if (tokenEnv && !/^HARNESS_ACTOR_[A-Z0-9_]+$/.test(tokenEnv)) throw new Error("Actor secrets must use a dedicated HARNESS_ACTOR_* environment reference");
    const identityPath = text(actor.identityPath, "identityPath");
    if (!identityPath.startsWith("/") || identityPath.startsWith("//")) throw new Error("Invalid identity path");
    if (session?.mode === "cookie") {
      const target = targets.find(target => target.id === session.target)!;
      const path = new URL(identityPath, target.origin).pathname, prefix = session.cookiePath!;
      if (!(prefix === "/" || path === prefix || path.startsWith(prefix + "/"))) throw new Error("Cookie identity endpoint is outside the configured cookie path");
    }
    return {
      id: text(actor.id, "actor id"), userId: text(actor.userId, "userId"), tenantId: text(actor.tenantId, "tenantId"),
      role: text(actor.role, "role"), ...(tokenEnv ? { tokenEnv } : {}), ...(session ? { session } : {}), identityPath,
      identityFields: { userId: jsonPointer(fields.userId, "userId pointer"), tenantId: jsonPointer(fields.tenantId, "tenantId pointer"), role: jsonPointer(fields.role, "role pointer") },
    };
  });
  if (actors.some(a => a.id === "anonymous")) throw new Error("anonymous is a reserved actor id");
  for (const [label, ids] of [["target", targets.map(t => t.id)], ["actor", actors.map(a => a.id)]] as const) {
    if (new Set(ids).size !== ids.length) throw new Error(`Duplicate ${label} id`);
  }
  let browser: BrowserResearchConfig | undefined;
  if (raw.browser !== undefined) {
    const value = object(raw.browser, "browser");
    if (value.schemaVersion !== 1 || Object.keys(value).some(key => key !== "schemaVersion")) throw new Error("Unsupported browser capability configuration");
    browser = { schemaVersion: 1 };
  }
  const cases = list(raw.cases, "cases").map(entry => {
    const c = object(entry, "case");
    if (c.kind !== undefined && c.kind !== "http-json" && c.kind !== "browser-execution") throw new Error("Unsupported checker recipe kind");
    if (c.kind === "browser-execution") {
      if (!browser) throw new Error("Browser cases require an explicit browser capability");
      if (["witness", "workflow", "positive", "negative", "before", "observe"].some(key => Object.hasOwn(c, key))) throw new Error("Browser and JSON checker recipes cannot be mixed");
      const probe = requestSpec(c.probe, targets, actors), vulnClass = text(c.vulnClass, "vulnClass"), matchPath = text(c.matchPath, "matchPath");
      if (classifyVulnerability(vulnClass).canonical !== "XSS") throw new Error("The browser-execution recipe proves XSS execution only");
      if (!matchPath.startsWith("/") || matchPath.startsWith("//") || /[?#\\\x00-\x1f\x7f]/.test(matchPath) || matchPath.length > 2048) throw new Error("Invalid browser matchPath");
      return { kind: "browser-execution" as const, id: text(c.id, "case id"), vulnClass, invariant: text(c.invariant, "invariant"), matchPath, probe, browser: browserRecipe(c.browser, targets, actors, probe) };
    }
    const witness = parseWitness(c.witness);
    const workflow = c.workflow === undefined ? undefined : parseWorkflow(c.workflow, { targets, actors });
    if (workflow) validateWorkflowWitness(workflow, witness);
    classifyVulnerability(text(c.vulnClass, "vulnClass"));
    const positive = list(c.positive, "positive controls").map(step => expectedStep(step, targets, actors));
    const negative = list(c.negative, "negative controls").map(request => workflow ? validateWorkflowControl(workflow, request, { targets, actors }) : requestSpec(request, targets, actors));
    if (!positive.length || !negative.length) throw new Error("Cases require executed positive and negative controls");
    const matchPath = text(c.matchPath, "matchPath");
    if (!matchPath.startsWith("/") || matchPath.startsWith("//") || /[?#\\\x00-\x1f\x7f]/.test(matchPath) || matchPath.length > 2048) throw new Error("Invalid case matchPath");
    const probe = requestSpec(c.probe, targets, actors);
    if (workflow) {
      const workflowProbe = workflow.steps.find(step => step.stage === "probe")!.request;
      if (workflowProbe.target !== probe.target || workflowProbe.actor !== probe.actor) throw new Error("Workflow probe actor/target differs from its candidate matching metadata");
    }
    return {
      id: text(c.id, "case id"), vulnClass: text(c.vulnClass, "vulnClass"), invariant: text(c.invariant, "invariant"), matchPath,
      positive, negative, probe,
      before: c.before === undefined ? undefined : list(c.before, "preconditions").map(step => expectedStep(step, targets, actors)),
      observe: c.observe === undefined ? undefined : requestSpec(c.observe, targets, actors),
      witness,
      ...(workflow ? { workflow } : {}),
    } satisfies CaseSpec;
  });
  if (new Set(cases.map(c => c.id)).size !== cases.length) throw new Error("Duplicate case id");
  let targetState: TargetStateContract | undefined;
  if (raw.targetState !== undefined) {
    const state = object(raw.targetState, "targetState");
    if (state.schemaVersion !== 1) throw new Error("Unsupported target-state contract version");
    const observations = list(state.observations, "state observations").map(entry => {
      const value = object(entry, "state observation");
      const step = expectedStep(value, targets, actors);
      const fingerprintPointers = list(value.fingerprintPointers, "state fingerprint pointers").map(pointer => jsonPointer(pointer, "state fingerprint pointer"));
      if (step.request.method !== "GET" || step.request.body !== undefined || step.expectStatus.some(status => status < 200 || status >= 300)) throw new Error("Target-state observations require GET and successful status codes");
      if (!fingerprintPointers.length || fingerprintPointers.length > 32 || new Set(fingerprintPointers).size !== fingerprintPointers.length) throw new Error("State fingerprints require 1–32 distinct pointers");
      return { ...step, fingerprintPointers };
    });
    if (!observations.length || observations.length > 8 || new Set(observations.map(step => step.name)).size !== observations.length) throw new Error("Target-state contract requires 1–8 distinctly named observations");
    targetState = { schemaVersion: 1, id: text(state.id, "target-state id"), revision: text(state.revision, "target-state revision"), observations };
    if (targetState.id.length > 128 || targetState.revision.length > 128) throw new Error("Target-state identity is too long");
  }
  const rate = object(raw.rate ?? {}, "rate");
  const labReset = raw.labReset === undefined ? undefined : parseLabReset(raw.labReset, { targets, actors });
  let timeBudget: import("./time-budget").TimeBudgetConfig | undefined;
  if (raw.timeBudget !== undefined) {
    const budget = object(raw.timeBudget, "timeBudget");
    if (budget.schemaVersion !== 1 || Object.keys(budget).some(key => !["schemaVersion", "maxSeconds", "cleanupSeconds"].includes(key))) throw new Error("Unsupported timeBudget schema or fields");
    const maxSeconds = integer(budget.maxSeconds, NaN, "timeBudget.maxSeconds"), cleanupSeconds = budget.cleanupSeconds ?? 0;
    if (maxSeconds > 86400 || !Number.isSafeInteger(cleanupSeconds) || Number(cleanupSeconds) < 0 || Number(cleanupSeconds) > 60) throw new Error("Time budget requires1..86400 main seconds and0..60 cleanup seconds");
    if (Number(cleanupSeconds) > 0 && !labReset) throw new Error("Extra cleanup time requires an explicit operator-owned loopback lab reset");
    timeBudget = { schemaVersion: 1, maxSeconds, cleanupSeconds: Number(cleanupSeconds) };
  }
  const maxRequests = integer(raw.maxRequests, 100, "target request cap");
  const stateMinimum = (targetState?.observations.reduce((count, step) => count + (step.request.actor === "anonymous" ? 1 : 2), 0) ?? 0) * 2;
  if (maxRequests < stateMinimum) throw new Error("Target request cap cannot cover before/after state observations and their fresh identities");
  if (labReset && maxRequests < stateMinimum + labResetRequestMinimum({ labReset, targets, actors } as RunConfig)) throw new Error("Target request cap cannot cover reset and selected-state verification");
  let model: RunConfig["model"];
  if (raw.model !== undefined) {
    const m = object(raw.model, "model");
    const budget = { maxRequests: integer(m.maxRequests, 8, "maxRequests"), maxOutputTokens: integer(m.maxOutputTokens, 2048, "maxOutputTokens"), maxTotalTokens: integer(m.maxTotalTokens, 128000, "maxTotalTokens") };
    if (budget.maxOutputTokens > budget.maxTotalTokens) throw new Error("Model output reservation exceeds total tokens");
    if (m.backend === "native-codex") {
      if (Object.keys(m).some(key => !["backend", "provider", "authProfileId", "authAccountTag", "id", "timeoutSeconds", "maxRequests", "maxOutputTokens", "maxTotalTokens"].includes(key)) || (m.provider !== "openai-codex" && m.provider !== "anthropic")) throw new Error("Native research forbids endpoint, API-key and pricing overrides");
      const authProfileId = text(m.authProfileId, "native auth profile"), authAccountTag = text(m.authAccountTag, "native account binding"), id = text(m.id, "native model"), timeoutSeconds = integer(m.timeoutSeconds, 60, "native model timeout");
      if (!/^[a-z][a-z0-9-]{0,47}$/.test(authProfileId) || !/^[a-f0-9]{64}$/.test(authAccountTag) || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(id) || timeoutSeconds > 300 || budget.maxRequests > 32) throw new Error("Native model/profile/budget exceeds its bounds");
      model = { backend: "native-codex", provider: m.provider as "openai-codex" | "anthropic", authProfileId, authAccountTag, id, timeoutSeconds, ...budget } satisfies NativeCodexModelConfig;
    } else {
      if (Object.keys(m).some(key => !["backend", "api", "id", "baseUrl", "apiKeyEnv", "timeoutSeconds", "maxRequests", "maxOutputTokens", "maxTotalTokens", "maxCostUsd", "pricing", "reasoningEffort", "tokenLimitField"].includes(key))) throw new Error("Compatible model configuration has unsupported fields");
      if (m.api !== undefined && !["chat-completions", "responses"].includes(String(m.api))) throw new Error("Compatible model api must be chat-completions or responses");
      if (m.reasoningEffort !== undefined && !["low", "medium", "high"].includes(String(m.reasoningEffort))) throw new Error("Compatible model reasoningEffort must be low, medium, or high");
      if (m.tokenLimitField !== undefined && !["max_tokens", "max_completion_tokens", "max_output_tokens"].includes(String(m.tokenLimitField))) throw new Error("Compatible model tokenLimitField must be max_tokens, max_completion_tokens, or max_output_tokens");
      if (m.backend !== undefined && m.backend !== "compatible-api") throw new Error("Unknown model backend");
      const endpoint = new URL(text(m.baseUrl, "model baseUrl"));
      if (!["http:", "https:"].includes(endpoint.protocol) || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) throw new Error("Invalid model API base URL");
      const compatible: ModelConfig = { ...(m.backend === undefined ? {} : { backend: "compatible-api" as const }),
        ...(m.api === undefined ? {} : { api: String(m.api) as "chat-completions" | "responses" }),
        id: text(m.id, "model id"), baseUrl: endpoint.toString().replace(/\/$/, ""),
        apiKeyEnv: m.apiKeyEnv === undefined ? undefined : text(m.apiKeyEnv, "apiKeyEnv"),
        ...(m.reasoningEffort === undefined ? {} : { reasoningEffort: String(m.reasoningEffort) as "low" | "medium" | "high" }),
        ...(m.tokenLimitField === undefined ? {} : { tokenLimitField: String(m.tokenLimitField) as "max_tokens" | "max_completion_tokens" | "max_output_tokens" }),
        timeoutSeconds: number(m.timeoutSeconds, 60, "model timeout"), ...budget };
      if (compatible.apiKeyEnv && !/^HARNESS_MODEL_[A-Z0-9_]+$/.test(compatible.apiKeyEnv)) throw new Error("Model key must use a dedicated HARNESS_MODEL_* reference");
      if (m.pricing !== undefined) { const p = object(m.pricing, "pricing"); compatible.pricing = { inputPerMillion: price(p.inputPerMillion), outputPerMillion: price(p.outputPerMillion) }; }
      if (m.maxCostUsd !== undefined) { compatible.maxCostUsd = number(m.maxCostUsd, NaN, "maxCostUsd"); if (!compatible.pricing) throw new Error("A USD admission cap requires explicit configured pricing; unknown is not zero"); }
      model = compatible;
    }
  }
  let inputPins: ResearchInputPins | undefined;
  if (raw.inputPins !== undefined) {
    const p = object(raw.inputPins, "inputPins");
    if (p.schemaVersion !== 1 || Object.keys(p).some(key => !["schemaVersion", "knowledgeDigest", "h1ReferenceFingerprint", "apiSpecSha256"].includes(key))) throw new Error("Unsupported research input pins");
    const digest = (value: unknown, label: string): string => { if (typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) throw new Error(`Invalid ${label}`); return value; };
    inputPins = { schemaVersion: 1,
      ...(p.knowledgeDigest === undefined ? {} : { knowledgeDigest: digest(p.knowledgeDigest, "knowledge digest") }),
      ...(p.h1ReferenceFingerprint === undefined ? {} : { h1ReferenceFingerprint: digest(p.h1ReferenceFingerprint, "H1 fingerprint") }),
      ...(p.apiSpecSha256 === undefined ? {} : { apiSpecSha256: digest(p.apiSpecSha256, "API digest") }) };
  }
  if (raw.execution !== undefined && raw.execution !== "offline-fixture") throw new Error("Unknown execution classification");
  const engagement = raw.engagement === undefined ? undefined : parseEngagementConfig(raw.engagement);
  const hackerone = raw.hackerone === undefined ? undefined : parseH1Config(raw.hackerone);
  const skillIds = raw.skillIds === undefined ? [] : list(raw.skillIds, "skillIds").map(x => text(x, "skill id"));
  if (hackerone?.exclusive && (skillIds.length || profile === "skill-rag" && !hackerone.methodIds?.length)) throw new Error("Exclusive HackerOne references require no shared skillIds; Skill+RAG requires explicitly selected admitted private methodIds");
  return {
    schemaVersion: 1, programId: text(raw.programId, "programId"), profile: profile as Profile,
    objective: text(raw.objective, "objective"), targets, actors, cases, model,
    ...(raw.execution === "offline-fixture" ? { execution: "offline-fixture" as const } : {}),
    ...(inputPins ? { inputPins } : {}),
    rate: { globalRps: integer(rate.globalRps, 5, "globalRps"), perHostRps: integer(rate.perHostRps, 2, "perHostRps") },
    maxRequests, timeoutSeconds: number(raw.timeoutSeconds, 15, "target timeout"),
    knowledgeDb: inside(typeof raw.knowledgeDb === "string" ? raw.knowledgeDb : "deliverables/vuln_knowledge_base.db"),
    skillIds,
    skillVerification: raw.skillVerification === "reviewed" ? "reviewed" : "human",
    ...(targetState ? { targetState } : {}),
    ...(labReset ? { labReset } : {}),
    ...(raw.apiSpec === undefined ? {} : { apiSpec: inside(text(raw.apiSpec, "apiSpec")) }),
    ...(hackerone ? { hackerone } : {}),
    ...(timeBudget ? { timeBudget } : {}),
    ...(browser ? { browser } : {}),
    ...(engagement ? { engagement } : {}),
  };
}
export function loadConfig(path: string): RunConfig { return parseConfig(JSON.parse(readProject(path))); }
export function publicConfig(config: RunConfig): Record<string, unknown> {
  return {
    schemaVersion: config.schemaVersion, programId: config.programId, profile: config.profile,
    objective: config.objective, targets: config.targets,
    actors: config.actors.map(({ tokenEnv: _secret, identityFields: _fields, session, ...actor }) => ({ ...actor, ...(session ? { session: { target: session.target, mode: session.mode, login: { path: session.login.path, method: session.login.method }, refresh: session.refresh ? { path: session.refresh.path, method: session.refresh.method } : null, logout: session.logout ? { path: session.logout.path, method: session.logout.method } : null, lifetimeSeconds: session.lifetimeSeconds, maxLifecycleRequests: session.maxLifecycleRequests } } : {}) })),
    rate: config.rate, maxRequests: config.maxRequests,
    skillVerification: config.skillVerification ?? "human",
    targetState: config.targetState ? { id: config.targetState.id, revision: config.targetState.revision, observations: config.targetState.observations.map(step => ({ name: step.name, request: step.request, fingerprintPointers: step.fingerprintPointers })) } : null,
    labReset: config.labReset ? { id: config.labReset.id, revision: config.labReset.revision, authorization: config.labReset.authorization, steps: config.labReset.steps.map(step => ({ name: step.name, target: step.request.target, path: step.request.path, method: step.request.method })) } : null,
    apiSpec: config.apiSpec ?? null,
    hackerone: config.hackerone ? { ...config.hackerone, networkAtRuntime: false, contextBudgetUnit: "serialized-UTF8-bytes-not-tokens" } : null,
    ...(config.timeBudget ? { timeBudget: config.timeBudget } : {}),
    ...(config.browser ? { browser: { schemaVersion: 1, execution: "contained-browser", networkAuthority: "existing-http-broker", modelCapability: "navigate-and-snapshot" } } : {}),
    engagement: config.engagement ?? null,
    execution: config.execution ?? "live", inputPins: config.inputPins ?? null,
    model: config.model ? { backend: config.model.backend ?? "compatible-api", id: config.model.id,
      ...(config.model.backend !== "native-codex" && config.model.api ? { api: config.model.api } : {}),
      maxRequests: config.model.maxRequests, maxOutputTokens: config.model.maxOutputTokens,
      maxTotalTokens: config.model.maxTotalTokens, timeoutSeconds: config.model.timeoutSeconds,
      ...(config.model.backend !== "native-codex" && config.model.reasoningEffort ? { reasoningEffort: config.model.reasoningEffort } : {}),
      ...(config.model.backend !== "native-codex" && config.model.tokenLimitField ? { tokenLimitField: config.model.tokenLimitField } : {}),
      ...(config.model.backend === "native-codex" ? { provider: config.model.provider, authProfileId: config.model.authProfileId,
        authAccountTag: config.model.authAccountTag, pricing: "subscription-price-unknown" } : {}) } : null,
  };
}
