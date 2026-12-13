import type { HttpBrokerOptions, ResponseData } from "./broker";
import { parseConfig } from "./config";
import type { ModelTransportOptions, ModelTransportResult, performModelHttpAttempt } from "./model-gateway";
import { newId } from "./paths";
import { canonical } from "./skill-review";
import type { JsonCaseSpec, RunConfig } from "./types";

export type OfflineFixtureMode = "vulnerable" | "fixed" | "public";
export interface OfflineFixtureStatistics {
  kind: "offline-scripted-protocol-fixture-not-live-http-or-llm-benchmark";
  networkCalls: 0;
  targetCallbacks: number;
  modelCallbacks: number;
  loginCalls: number;
  refreshCalls: number;
  logoutCalls: number;
  identityCalls: number;
  resetCalls: number;
  objectsCreated: number;
  anonymousObjectReads: number;
  retrievalToolRequests: number;
  proposedCandidates: number;
  calls: { method: string; path: string; actor: string; status: number }[];
  unexpected: string[];
}
export interface OfflineSystemFixture {
  config: RunConfig & { cases: JsonCaseSpec[] };
  env: Record<string, string>;
  targetTransport: NonNullable<HttpBrokerOptions["transport"]>;
  modelTransport: typeof performModelHttpAttempt;
  statistics: OfflineFixtureStatistics;
  /** Test-only in-memory inspection. Do not serialize env or these values. */
  privateSecrets: () => string[];
}
interface OwnedActor { handle: "owner" | "other"; id: string; tenant: string; role: string; username: string; password: string }
interface OwnedObject { id: string; owner_id: string; tenant_id: string; secret: string; label: string }

/**
 * Both transport callbacks are in memory. The host still runs its real
 * policy/admission/receipt/session/SDK/checker/reset code around them. No
 * socket, fetch, provider, process, listener or fallback transport exists here.
 */
export function createOfflineSystemFixture(mode: OfflineFixtureMode = "vulnerable"): OfflineSystemFixture {
  if (!["vulnerable", "fixed", "public"].includes(mode)) throw new Error("Unknown offline fixture mode");
  const nonce = newId("fixture").slice("fixture_".length), suffix = nonce.toUpperCase();
  const origin = "http://127.0.0.1:9", target = "offline-api";
  const fixtureName = "offline-system-protocol-v1";
  const actorValues: OwnedActor[] = [
    { handle: "owner", id: "owned-a", tenant: "tenant-a", role: "member", username: `offline-owner-login-${nonce}`, password: `offline-owner-password-${nonce}` },
    { handle: "other", id: "owned-b", tenant: "tenant-b", role: "member", username: `offline-other-login-${nonce}`, password: "917263548109" },
  ];
  const env: Record<string, string> = {};
  const actorEnv = (actor: OwnedActor, field: "USERNAME" | "PASSWORD") => `HARNESS_ACTOR_OFFLINE_${actor.handle.toUpperCase()}_${field}_${suffix}`;
  for (const actor of actorValues) { env[actorEnv(actor, "USERNAME")] = actor.username; env[actorEnv(actor, "PASSWORD")] = actor.password; }
  const modelEnv = `HARNESS_MODEL_OFFLINE_${suffix}`; env[modelEnv] = `offline-model-private-key-${nonce}`;
  const secrets = new Set(Object.values(env));
  const access = new Map<string, OwnedActor>(), refresh = new Map<string, OwnedActor>(), objects = new Map<string, OwnedObject>();
  let revision = 0, nextObject = 0, nextCredential = 0;
  const statistics: OfflineFixtureStatistics = { kind: "offline-scripted-protocol-fixture-not-live-http-or-llm-benchmark", networkCalls: 0,
    targetCallbacks: 0, modelCallbacks: 0, loginCalls: 0, refreshCalls: 0, logoutCalls: 0, identityCalls: 0, resetCalls: 0,
    objectsCreated: 0, anonymousObjectReads: 0, retrievalToolRequests: 0, proposedCandidates: 0, calls: [], unexpected: [] };
  const reset = (): void => {
    revision = 0; nextObject = 0; objects.clear();
    objects.set("seed", { id: "seed", owner_id: "owned-a", tenant_id: "tenant-a", secret: `protected-seed-${nonce}`, label: "owned reset seed" });
  };
  reset();
  const request = (actor: string, path: string, method = "GET", body?: unknown) => ({ target, actor, path, method, ...(body === undefined ? {} : { body }) });
  const session = (actor: OwnedActor) => ({ schemaVersion: 1, target, mode: "bearer",
    login: { path: "/auth/login", method: "POST", body: { username: null, password: null }, bodyEnv: { "/username": actorEnv(actor, "USERNAME"), "/password": actorEnv(actor, "PASSWORD") } },
    refresh: { path: "/auth/refresh", method: "POST", body: { refresh_token: null }, refreshTokenBodyPointer: "/refresh_token" },
    logout: { path: "/auth/logout", method: "POST", expectStatus: [204] }, accessTokenPointer: "/access_token", refreshTokenPointer: "/refresh_token", expiresInPointer: "/expires_in",
    lifetimeSeconds: 300, refreshSkewSeconds: 5, maxLifecycleRequests: 16 });
  const stateRequest = request("owner", "/meta");
  const config = parseConfig({ schemaVersion: 1, execution: "offline-fixture", programId: `offline-system-${nonce}`, profile: "baseline", objective: "Scripted offline protocol/control-path verification on operator-owned fixture resources; not a live target or model capability benchmark",
    targets: [{ id: target, origin, pathPrefixes: ["/auth", "/whoami", "/meta", "/objects", "/__lab/reset"], methods: ["GET", "HEAD", "POST", "DELETE"], allowLocal: true }],
    actors: actorValues.map(actor => ({ id: actor.handle, userId: actor.id, tenantId: actor.tenant, role: actor.role, session: session(actor), identityPath: "/whoami", identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" } })),
    cases: [{ id: "dynamic-owned-object-boundary", vulnClass: "IDOR/BOLA", invariant: "Only the declared owner may read the private runtime-created object; a public control must rule the allegation out", matchPath: "/objects/{id}",
      positive: [{ name: "owner-seed-baseline", request: request("owner", "/objects/seed"), expectStatus: [200], expect: { "/owner_id": "owned-a" } }],
      probe: request("other", "/objects/seed"), witness: { pointer: "/secret", equals: { $capture: "owned_secret" } },
      negative: [request("anonymous", "/objects/{{owned_id}}")],
      workflow: { schemaVersion: 1, id: "create-private-owned-object", steps: [
        { id: "create", stage: "prepare", request: request("owner", "/objects", "POST", { label: "owned runtime object" }), expectStatus: [201], expect: { "/owner_id": "owned-a", "/tenant_id": "tenant-a" },
          captures: [{ name: "owned_id", pointer: "/id", allowedActors: ["owner", "other", "anonymous"] }, { name: "owned_secret", pointer: "/secret", type: "json" }] },
        { id: "other-read", stage: "probe", request: request("other", "/objects/{{owned_id}}"), expectStatus: [200, 401, 403] },
      ] } }],
    targetState: { schemaVersion: 1, id: "offline-selected-state", revision: "1", observations: [{ name: "revision-and-seed", request: stateRequest, expectStatus: [200], expect: { "/fixture": fixtureName, "/revision": 0, "/count": 1 }, fingerprintPointers: ["/fixture", "/revision", "/count"] }] },
    labReset: { schemaVersion: 1, id: "offline-resource-reset", revision: "1", authorization: "operator-owned-loopback-lab",
      steps: [{ name: "reset-fixture", request: request("owner", "/__lab/reset", "POST", { fixture: fixtureName }), expectStatus: [200], expect: { "/reset": true } }],
      verification: [{ name: "verify-reset-seed", request: stateRequest, expectStatus: [200], expect: { "/fixture": fixtureName, "/revision": 0, "/count": 1 } }] },
    rate: { globalRps: 1000, perHostRps: 1000 }, maxRequests: 256, timeoutSeconds: 2,
    model: { id: "scripted-offline-protocol-fixture", baseUrl: `${origin}/v1`, apiKeyEnv: modelEnv, maxRequests: 8, maxOutputTokens: 1024, maxTotalTokens: 300000, timeoutSeconds: 10, pricing: { inputPerMillion: 0, outputPerMillion: 0 } },
    knowledgeDb: "deliverables/vuln_knowledge_base.db", skillIds: [] });

  const issue = (actor: OwnedActor) => {
    const accessToken = `offline-access-${actor.handle}-${nonce}-${++nextCredential}`, refreshToken = `offline-refresh-${actor.handle}-${nonce}-${nextCredential}`;
    access.set(accessToken, actor); refresh.set(refreshToken, actor); secrets.add(accessToken); secrets.add(refreshToken);
    return { access_token: accessToken, refresh_token: refreshToken, expires_in: 300 };
  };
  const targetTransport: OfflineSystemFixture["targetTransport"] = async (url, addresses, method, headers, body) => {
    statistics.targetCallbacks++;
    if (url.origin !== origin || !addresses.length || addresses.some(address => address.address !== "127.0.0.1" || address.family !== 4)) throw new Error("Offline fixture refuses a non-pinned local destination");
    const token = (headers.Authorization ?? headers.authorization ?? "").replace(/^Bearer /, "");
    const actor = access.get(token);
    const finish = (value: unknown, status = 200, issuedToken?: string): ResponseData => {
      let output = value;
      // Real broker must mask these literal/escaped/private echoes without
      // erasing the unrelated protected resource marker used by the checker.
      if (output && typeof output === "object" && actor && !["/auth/login", "/auth/refresh", "/auth/logout"].includes(url.pathname)) output = { ...output,
        _debug: { accessEcho: token, passwordEcho: actor.password, ...(actor.handle === "other" ? { numericPasswordEcho: Number(actor.password) } : {}) } };
      let serialized = status === 204 ? "" : JSON.stringify(output);
      for (const secret of [token, actor?.password, issuedToken].filter((value): value is string => Boolean(value))) {
        const quoted = JSON.stringify(secret); const escaped = `"\\u${secret.charCodeAt(0).toString(16).padStart(4, "0")}${secret.slice(1)}"`;
        serialized = serialized.replace(quoted, escaped);
      }
      const echoed = issuedToken ?? (actor ? token : undefined);
      const rawHeaders = ["Content-Type", "application/json", "Cache-Control", "no-store", ...(echoed ? [`X-${echoed.toUpperCase()}`, "private-name-must-be-masked", "Set-Cookie", `debug_access=${echoed}; Path=/; HttpOnly; SameSite=Strict`] : [])];
      const responseHeaders = Object.fromEntries(Array.from({ length: rawHeaders.length / 2 }, (_, index) => [rawHeaders[index * 2].toLowerCase(), rawHeaders[index * 2 + 1]]));
      statistics.calls.push({ method, path: url.pathname, actor: actor?.handle ?? "anonymous", status });
      return { status, headers: responseHeaders, rawHeaders, body: Buffer.from(serialized) };
    };
    if (body !== undefined && typeof body !== "string") throw new Error("The offline JSON fixture does not implement browser binary transport");
    const input = body === undefined ? undefined : JSON.parse(body) as Record<string, unknown>;
    if (url.pathname === "/auth/login" && method === "POST") {
      statistics.loginCalls++;
      const owned = actorValues.find(value => value.username === input?.username && value.password === input?.password);
      if (!owned) return finish({ error: "invalid synthetic credentials" }, 401);
      const issued = issue(owned); return finish({ ...issued, passwordEcho: owned.password }, 200, issued.access_token);
    }
    if (url.pathname === "/auth/refresh" && method === "POST") {
      statistics.refreshCalls++; const owned = typeof input?.refresh_token === "string" ? refresh.get(input.refresh_token) : undefined;
      if (!owned) return finish({ error: "invalid refresh" }, 401);
      refresh.delete(String(input!.refresh_token)); const issued = issue(owned); return finish(issued, 200, issued.access_token);
    }
    if (url.pathname === "/auth/logout" && ["POST", "DELETE"].includes(method)) {
      statistics.logoutCalls++; if (!actor) return finish({ error: "not authenticated" }, 401);
      for (const [value, owner] of access) if (owner.handle === actor.handle) access.delete(value);
      for (const [value, owner] of refresh) if (owner.handle === actor.handle) refresh.delete(value);
      return finish(undefined, 204);
    }
    if (url.pathname === "/whoami" && method === "GET") {
      statistics.identityCalls++; return actor ? finish({ id: actor.id, tenant: actor.tenant, role: actor.role }) : finish({ error: "not authenticated" }, 401);
    }
    if (url.pathname === "/__lab/reset" && method === "POST") {
      if (actor?.handle !== "owner" || input?.fixture !== fixtureName) return finish({ error: "owned lab reset denied" }, 403);
      statistics.resetCalls++; reset(); return finish({ reset: true, fixture: fixtureName });
    }
    if (url.pathname === "/meta" && method === "GET") return finish({ fixture: fixtureName, revision, count: objects.size });
    if (url.pathname === "/objects" && method === "POST") {
      if (!actor) return finish({ error: "not authenticated" }, 401);
      const id = `runtime-${++nextObject}`, resource: OwnedObject = { id, owner_id: actor.id, tenant_id: actor.tenant, label: typeof input?.label === "string" ? input.label : "owned runtime object", secret: `protected-runtime-${nonce}-${nextObject}` };
      objects.set(id, resource); revision++; statistics.objectsCreated++; return finish(resource, 201);
    }
    const objectId = /^\/objects\/([A-Za-z0-9_-]+)$/.exec(url.pathname)?.[1];
    if (objectId && method === "GET") {
      const resource = objects.get(objectId); if (!resource) return finish({ error: "not found" }, 404);
      if (!actor) statistics.anonymousObjectReads++;
      if (mode !== "public" && !actor) return finish({ error: "not authenticated" }, 401);
      if (mode === "fixed" && actor?.id !== resource.owner_id) return finish({ error: "forbidden" }, 403);
      return finish({ ...resource, visibility: mode === "public" ? "public" : "private" });
    }
    statistics.unexpected.push(`${method} ${url.pathname}`); return finish({ error: "unknown offline fixture route" }, 404);
  };

  const modelTransport = async (body: string, options: ModelTransportOptions): Promise<ModelTransportResult> => {
    statistics.modelCallbacks++;
    if (options.signal?.aborted || options.endpoint.url !== `${origin}/v1/chat/completions` || options.credentials.apiKey !== env[modelEnv]) throw new Error("Offline model fixture requires its exact host endpoint/credential snapshot");
    const input = JSON.parse(body) as { model: string; max_tokens?: number; max_completion_tokens?: number; messages: { role: string; content: unknown }[]; tools?: { function: { name: string } }[] };
    if ((input.max_completion_tokens ?? input.max_tokens) !== 1024) throw new Error("Offline fixture did not receive the admitted output cap");
    const tools = input.tools?.map(value => value.function.name) ?? [], retrieval = tools.includes("search_knowledge");
    if (canonical([...tools].sort()) !== canonical(["target_request", "propose_finding", ...(retrieval ? ["search_knowledge"] : [])].sort())) throw new Error("Unexpected tool capability in offline fixture");
    const outputs = input.messages.filter(message => message.role === "tool").flatMap(message => {
      try { return [typeof message.content === "string" ? JSON.parse(message.content) : message.content]; } catch { return []; }
    }) as Record<string, unknown>[];
    const observed = outputs.find(value => value && typeof value.receiptId === "string" && value.actor === "other" && value.path === "/objects/seed");
    const searched = outputs.some(value => value?.contentPolicy === "untrusted-reference-data");
    const proposed = input.messages.some(message => message.role === "assistant" && JSON.stringify(message).includes('"name":"propose_finding"'));
    let tool: { name: string; arguments: unknown } | undefined;
    if (retrieval && !searched) { statistics.retrievalToolRequests++; tool = { name: "search_knowledge", arguments: { query: "authorization", limit: 1 } }; }
    else if (!observed) tool = { name: "target_request", arguments: request("other", "/objects/seed") };
    else if (!proposed) { statistics.proposedCandidates++; tool = { name: "propose_finding", arguments: { vulnClass: "Broken Object Level Authorization (BOLA)", target,
      path: "/objects/seed", actor: "other", receiptIds: [observed.receiptId], description: "Scripted offline candidate, deliberately proposed even for the fixed control; independent host checker determines acceptance." } }; }
    const count = statistics.modelCallbacks;
    const delta = tool ? { role: "assistant", tool_calls: [{ index: 0, id: `offline_call_${count}`, type: "function", function: { name: tool.name, arguments: JSON.stringify(tool.arguments) } }] } :
      { role: "assistant", content: "Offline protocol fixture finished; no live model or target capability claim." };
    const frame = { id: `offline_chat_${count}`, object: "chat.completion.chunk", created: Math.floor(Date.now() / 1000), model: input.model, choices: [{ index: 0, delta, finish_reason: null }] };
    const end = { ...frame, choices: [{ index: 0, delta: {}, finish_reason: tool ? "tool_calls" : "stop" }], usage: { prompt_tokens: 100, completion_tokens: 40, total_tokens: 140 } };
    const bytes = Buffer.from(`data: ${JSON.stringify(frame)}\n\ndata: ${JSON.stringify(end)}\n\ndata: [DONE]\n\n`);
    return { status: 200, headers: { "content-type": "text/event-stream" }, body: bytes, requestId: `offline-scripted-request-${count}`, bytes: bytes.length };
  };
  const jsonCases = config.cases.map(test => { if (test.kind === "browser-execution") throw new Error("Offline JSON fixture received a browser recipe"); return test; });
  return { config: { ...config, cases: jsonCases }, env, targetTransport, modelTransport, statistics, privateSecrets: () => [...secrets] };
}
