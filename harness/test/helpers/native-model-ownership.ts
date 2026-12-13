import assert from "node:assert/strict";
import { closeSync, fstatSync, mkdtempSync, openSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { join, sep } from "node:path";
import { directory, inside, isolateProcess, ROOT } from "../../src/paths";
import type { AgentProgress, TaskToolDetails } from "@oh-my-pi/pi-coding-agent";
import type { AgentSession } from "@oh-my-pi/pi-coding-agent/session/agent-session";
import type { ModelSessionLease, RootModelSessionLease } from "../../src/model-attribution";

isolateProcess();
const scenario = process.argv[2];
const taskScout = scenario === "task-scout";
const scope = inside(process.argv[3] ?? "");
assert(scope.startsWith(join(ROOT, ".state/harness/tests") + sep));
const workspace = taskScout
  ? realpathSync(mkdtempSync(join(directory(join(ROOT, "harness/workspaces")), "native-task-")))
  : directory(join(scope, "workspace"));
const agentDir = directory(join(scope, "agent"));
process.env.HOME = directory(join(scope, "home"));
process.env.PI_CODING_AGENT_DIR = agentDir;
process.env.PI_REQ_DEBUG = "0";
process.env.PI_CODEX_DEBUG = "0";
process.env.PI_REQUEST_COMPRESSION = "0";
process.chdir(directory(join(agentDir, "bootstrap")));

const originalFetch = globalThis.fetch;
let externalFetches = 0;
globalThis.fetch = async () => { externalFetches++; throw new Error("Native ownership fixture forbids external fetch"); };

const { AuthStorage, resolveCredentialIdentityKey, streamSimple } = await import("@oh-my-pi/pi-ai");
const { AgentRegistry, ModelRegistry, SessionManager, Settings, createAgentSession, sessionHostParent } = await import("@oh-my-pi/pi-coding-agent");
const { getNativeInferenceContext, runNativeInference } = await import("@oh-my-pi/pi-ai/utils/inference-context");
const { postmortem, setAgentDir, setProjectDir } = await import("@oh-my-pi/pi-utils");
const { SESSION_EXIT_CUSTOM_TYPE } = await import("@oh-my-pi/pi-coding-agent/session/exit-diagnostics");
const { CodexGateway } = await import("../../src/codex-gateway");
const { modelUsage } = await import("../../src/model-ledger");
const { modelHttpStream } = await import("../../src/model-http-stream");
const { account, endpoint, fixtureAccountId, fixtureNativeKey, nativeReply, object } = await import("./codex-ownership");
setAgentDir(agentDir);
setProjectDir(workspace);

const captureSettled = Promise.withResolvers<void>();
const wireSelections: { model: unknown; effort: unknown }[] = [];
const a = account({
  maxRequests: scenario === "children" ? 3 : 4,
  ...(taskScout ? { maxTotalTokens: 1_000_000 } : {}),
}, (kind, data) => {
  if (taskScout && kind === "codex_physical_attempt") {
    const value = object(data);
    wireSelections.push({ model: value.wireModel, effort: value.requestedReasoningEffort });
  }
  if (kind !== "model_attempt_settled") return;
  const id = object(data).id;
  if (typeof id !== "string") return;
  const row = a.db.query<{ metadata: string }, [string]>("SELECT metadata FROM model_attempts WHERE id=?").get(id);
  if (row && object(JSON.parse(row.metadata)).purpose === "memory") captureSettled.resolve();
});
let calls = 0;
let capturedOwner: object | undefined;
let captureWireSession: string | null = null;
let taskHTTP: ((request: IncomingMessage, response: ServerResponse) => void) | undefined;
let closeTask: (() => Promise<void>) | undefined;
const server = createServer((request, response) => {
  calls++;
  if (taskHTTP) { taskHTTP(request, response); return; }
  response.writeHead(200, { "content-type": "text/event-stream" });
  response.end(nativeReply());
});
const ready = Promise.withResolvers<void>();
server.once("error", ready.reject);
server.listen(0, "127.0.0.1", ready.resolve);
await ready.promise;
const address = server.address();
assert(address && typeof address !== "string");
const gateway = new CodexGateway(a, { fixtureTransport: request => {
  const context = getNativeInferenceContext();
  if (context?.purpose === "memory") { capturedOwner = context.owner; captureWireSession = request.headers.get("session_id"); }
  return modelHttpStream({ ...request, url: new URL(`http://127.0.0.1:${address.port}/responses`) });
} });
const uninstall = gateway.install();
const auth = await AuthStorage.create(join(agentDir, "auth.db"), taskScout ? {
  // This fixture has one fresh stored OAuth row, not a live quota provider.
  usageProviderResolver: () => undefined,
  rankingStrategyResolver: () => undefined,
} : undefined);
if (taskScout) {
  await auth.credentials.upsert("openai-codex", {
    type: "oauth", access: fixtureNativeKey, refresh: "owned-fixture-refresh",
    expires: Date.now() + 3_600_000, accountId: fixtureAccountId,
    email: "owned-native-task@example.invalid",
  });
} else auth.keys.setRuntime("openai-codex", fixtureNativeKey);
const capture = scenario === "capture";
const settings = Settings.isolated({
  enabledProviders: ["openai-codex"], "providers.openaiWebsockets": "off", "providers.cacheWarming": "off",
  "retry.enabled": false, "retry.modelFallback": false, "compaction.enabled": false,
  "advisor.enabled": false, "memory.backend": "off", "autolearn.enabled": capture,
  "autolearn.autoContinue": capture, "autolearn.minToolCalls": 0,
  "includeWorkspaceTree": false, "secrets.enabled": false, "tools.speculativeExecution.enabled": false,
  "images.urls.enabled": false, "launch.enabled": false,
  ...(taskScout ? {
    defaultThinkingLevel: "medium",
    "async.enabled": false, "async.widgets": false,
    "task.batch": false, "task.structured": false, "task.enableEffort": false,
  } : {}),
});
const models = new ModelRegistry(auth, join(agentDir, "models.yml"), { ignoreLocalModelConfig: true, settings, cacheDbPath: join(agentDir, "model-cache.sqlite") });
const selected = models.find("openai-codex", "gpt-6.1-sol");
assert(selected && selected.api === "openai-codex-responses", "Pinned native Codex model is unavailable");
const registry = taskScout ? AgentRegistry.global() : new AgentRegistry();
const sessions: AgentSession[] = [];
const disposed = new Set<AgentSession>();
const leases: ModelSessionLease[] = [];
const rootManager = SessionManager.create(workspace, directory(join(agentDir, "sessions")));
const guard = (id: string, parentId?: string) => ({
  agentId: id,
  isCurrent: (generation: object) => { const ref = registry.get(id); return ref === generation && ref.parentId === parentId; },
  canDispatch: (generation: object) => { const ref = registry.get(id); return ref === generation && ref.session !== null && !ref.session.isDisposed; },
});
const rootLease: RootModelSessionLease | undefined = taskScout ? undefined :
  gateway.attribution.issueRoot({ ...guard("Main"), chatId: rootManager.getSessionId(), model: selected, accountId: fixtureAccountId });
if (rootLease) leases.push(rootLease);

async function createNative(id: string, manager: InstanceType<typeof SessionManager>, lease: ModelSessionLease, parent?: AgentSession) {
  const parentLink = parent ? sessionHostParent(parent, registry) : undefined;
  if (parent) assert(parentLink, "Native child has no real admitted parent");
  const result = await createAgentSession({
    cwd: workspace, agentDir, settings, authStorage: auth, modelRegistry: models, model: selected,
    sessionManager: manager, agentRegistry: registry, agentId: id,
    ...(parent ? { parentAgentId: "Main", parentTaskPrefix: id, taskDepth: 1, hostCreationKind: "child" as const, hostParent: parentLink, parentInferenceRef: parentLink!.ref } : {}),
    ...(scenario === "children" ? { hostAdmissionToken: Object.freeze({}) } : {}),
    bindInferenceOwner: lease.bind,
    hostCleanup: () => lease.close(),
    isToolAllowed: name => capture && !parent && name === "manage_skill",
    toolNames: capture && !parent ? ["manage_skill"] : [],
    restrictToolNames: !capture || !!parent,
    agentDefinitions: [], skills: [], rules: [], contextFiles: [], promptTemplates: [], slashCommands: [], extensions: [],
    additionalDirectories: [], additionalExtensionPaths: [], preloadedExtensionPaths: [], preloadedCustomToolPaths: [],
    disableExtensionDiscovery: true, enableMCP: false, enableLsp: false, enableIrc: false,
    cacheWarming: false, autoTitle: false, autoApprove: false, hasUI: false, interactivePrompts: false,
    skipPythonPreflight: true, bindProcessState: false, allowSessionModelFallback: false, spawns: "",
    systemPrompt: () => ["Owned native model-ownership engineering fixture. Return a short text answer."],
  });
  sessions.push(result.session);
  return result.session;
}
function stopped(session: AgentSession): void {
  const message = session.messages.findLast(value => value.role === "assistant");
  assert(message?.role === "assistant");
  assert.equal(message.stopReason, "stop", message.errorMessage);
}
function contains(error: unknown, expected: Error): boolean {
  return error === expected || error instanceof AggregateError && error.errors.some(value => contains(value, expected));
}
function deniedRequest(owner: object) {
  return runNativeInference(owner, "helper", () => gateway.dispatch(selected!, endpoint, {
    method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${fixtureNativeKey}`, "chatgpt-account-id": fixtureAccountId },
    body: JSON.stringify({ model: selected!.requestModelId ?? selected!.id, stream: true, input: [] }),
  }));
}

async function nativeTaskScout(): Promise<Record<string, unknown>> {
  const [
    { installWorkbenchAdmission, issueRootSession },
    { createContainedMCP },
    { createWorkspaceTools },
    { WorkspaceJobBridge },
    { spawnIsolatedWorker },
    { initializeExtensions },
    { cfgDefaultThinkingLevel },
    { ThinkingLevel },
  ] = await Promise.all([
    import("../../src/session-admission"),
    import("../../src/mcp-integration"),
    import("../../src/workspace-tools"),
    import("../../src/workspace-scope"),
    import("../../src/worker-isolation"),
    import("@oh-my-pi/pi-coding-agent/modes/runtime-init"),
    import("@oh-my-pi/pi-coding-agent/session/settings"),
    import("@oh-my-pi/pi-agent-core/thinking"),
  ]);
  const model = selected!;
  const marker = "owned-read-only-scout-source";
  writeFileSync(join(workspace, "owned.txt"), `${marker}\n`);
  const credential = auth.credentials.getOAuth("openai-codex");
  assert(credential);
  const identityKey = resolveCredentialIdentityKey("openai-codex", credential);
  assert(identityKey);
  const rootNames = new Set(["task", "wait", "yield", "read", "glob", "grep", "write"]);
  let adapter: Awaited<ReturnType<typeof createWorkspaceTools>> | undefined;
  let mcp: Awaited<ReturnType<typeof createContainedMCP>> | undefined;
  let admission: ReturnType<typeof installWorkbenchAdmission> | undefined;
  let child: AgentSession | undefined;
  let childReadCalls = 0;
  let servedChild: NonNullable<AgentSession["servingModel"]> | undefined;
  let held: ServerResponse | undefined;
  let httpFailure: Error | undefined;
  const controller = new AbortController();
  const entered = Promise.withResolvers<ServerResponse>();
  void entered.promise.catch(() => {});
  const wires: Array<{
    body: Record<string, unknown>;
    accountId: string | string[] | undefined;
    sessionId: string | string[] | undefined;
  }> = [];
  const progress: AgentProgress[] = [];
  const runtimeErrors: unknown[] = [];
  const toolDefinition = (body: Record<string, unknown>, name: string) => {
    for (const value of Array.isArray(body.tools) ? body.tools : []) {
      const tool = object(value);
      if (tool.name === name) return tool;
    }
    throw new Error(`Native wire did not advertise ${name}`);
  };
  const wireEffort = (body: Record<string, unknown>): unknown => {
    let effort = object(body.reasoning).effort;
    for (const value of Array.isArray(body.input) ? body.input : []) {
      const item = object(value);
      if (item.type === "configuration_update") effort = object(item.reasoning).effort;
    }
    return effort;
  };
  const readReply = (): string => {
    const item = {
      id: "fc_owned_read", type: "function_call", call_id: "call_owned_read",
      name: "read", arguments: JSON.stringify({ path: "owned.txt" }), status: "completed",
    };
    return [
      { type: "response.created", response: { id: "resp_owned_read", status: "in_progress", output: [] } },
      { type: "response.output_item.added", output_index: 0, item: { ...item, arguments: "", status: "in_progress" } },
      { type: "response.function_call_arguments.delta", item_id: item.id, output_index: 0, delta: item.arguments },
      { type: "response.function_call_arguments.done", item_id: item.id, output_index: 0, arguments: item.arguments },
      { type: "response.output_item.done", output_index: 0, item },
      { type: "response.completed", response: {
        id: "resp_owned_read", status: "completed", output: [item],
        usage: { input_tokens: 20, output_tokens: 10 },
      } },
    ].map(event => `data: ${JSON.stringify(event)}\n\n`).join("");
  };
  taskHTTP = (request, response) => {
    const index = calls;
    const chunks: Buffer[] = [];
    let bytes = 0;
    request.on("data", (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > 4 * 1024 * 1024) {
        const error = new Error("Owned task wire exceeds fixture bound");
        httpFailure ??= error;
        entered.reject(error);
        request.destroy(error); response.destroy(error);
        return;
      }
      chunks.push(chunk);
    });
    request.once("error", error => { httpFailure ??= error; entered.reject(error); });
    request.once("end", () => {
      try {
        const body = object(JSON.parse(Buffer.concat(chunks).toString("utf8")));
        wires[index - 1] = {
          body, accountId: request.headers["chatgpt-account-id"],
          sessionId: request.headers.session_id,
        };
        response.writeHead(200, { "content-type": "text/event-stream" });
        if (index === 2) {
          assert(child, "The actual native task did not admit its scout");
          assert.equal(toolDefinition(body, "read").type, "function");
          response.end(readReply());
        } else if (index === 3) {
          held = response;
          entered.resolve(response);
        } else if (index === 1 || index === 4) response.end(nativeReply());
        else throw new Error("Owned task exceeded its single shared request grant");
      } catch (value) {
        const error = value instanceof Error ? value : new Error(String(value));
        httpFailure ??= error;
        entered.reject(error);
        response.destroy(error);
      }
    });
  };
  closeTask = async () => {
    if (held && !held.writableEnded) held.end(nativeReply());
    controller.abort();
    const errors: unknown[] = [];
    try { await admission?.close(); } catch (error) { errors.push(error); }
    try { await mcp?.close(); } catch (error) { errors.push(error); }
    try { await adapter?.close(); } catch (error) { errors.push(error); }
    if (errors.length) throw new AggregateError(errors, "Owned native task cleanup failed");
  };
  const rootId = rootManager.getSessionId();
  adapter = await createWorkspaceTools({
    workspace, workspaceAccess: "read-write", spawnWorker: spawnIsolatedWorker,
    jobs: new WorkspaceJobBridge(rootId, { maxJobs: 4, maxTimeoutSeconds: 120, maxReadySeconds: 30 }),
  });
  mcp = await createContainedMCP({
    workspace,
    workspaceAccess: "read-write",
    servers: [],
    approvedExecutableRoots: [],
    approvedRuntimePaths: [],
  });
  await mcp.manager.waitForStartup(30_000);
  admission = installWorkbenchAdmission({
    workspace, scopeRootId: rootId, attribution: gateway.attribution,
    rootWorkspace: adapter, workspaceOptions: { spawnWorker: spawnIsolatedWorker },
    mcp,
    nativeToolNames: ["task", "wait", "yield"],
    isOperatorModelAllowed: value =>
      value.provider === model.provider && value.id === model.id &&
      value.api === model.api && value.baseUrl === model.baseUrl &&
      value.requestModelId === model.requestModelId && value.transport === model.transport,
    getOperatorAccount: () => ({ provider: "openai-codex", identityKey, accountId: fixtureAccountId }),
    workspacePrivateGrant: (native, assertCurrent) => {
      const artifacts = native.getArtifactManager?.();
      assert(artifacts);
      const artifact = directory(artifacts.dir);
      return {
        privateRoot: agentDir, artifactDirectories: [artifact],
        localArtifactsDirectory: artifact, memoryRoot: directory(join(agentDir, "owned-memory")),
        assertCurrent,
      };
    },
    recordChildSession: session => {
      assert.equal(child, undefined, "Exactly one scout must be admitted");
      child = session;
      sessions.push(session);
      session.subscribe(event => {
        if (event.type === "tool_execution_end" && event.toolName === "read" && !event.isError) childReadCalls++;
        if (event.type === "message_end" && event.message.role === "assistant" && event.message.stopReason === "stop") {
          const served = session.servingModel;
          if (served) servedChild = { ...served };
        }
      });
    },
  });
  const created = await createAgentSession(issueRootSession({
    cwd: workspace, agentDir, settings, authStorage: auth, modelRegistry: models, model,
    sessionManager: rootManager, agentRegistry: registry, agentId: "Main",
    thinkingLevel: ThinkingLevel.Medium,
    toolNames: [...rootNames], customTools: adapter.tools,
    isToolAllowed: name => rootNames.has(name), restrictToolNames: false,
    agentDefinitions: [], skills: [], rules: [], contextFiles: [], promptTemplates: [], slashCommands: [],
    extensions: [], additionalDirectories: [], additionalExtensionPaths: [],
    preloadedExtensionPaths: [], preloadedCustomToolPaths: [], disableExtensionDiscovery: true,
    enableMCP: true, mcpManager: mcp.manager, mcpTools: mcp.tools,
    enableLsp: false, enableIrc: false,
    cacheWarming: false, autoTitle: false, autoApprove: true,
    hasUI: false, interactivePrompts: false, skipPythonPreflight: true,
    bindProcessState: false, allowSessionModelFallback: false, spawns: "scout",
    systemPrompt: () => ["Owned native task engineering fixture. Return the owned reply unless the fixture supplies a read call."],
  }, "workbench"));
  const root = created.session;
  sessions.push(root);
  await initializeExtensions(root, {
    reportSendError: (_action, error) => { runtimeErrors.push(error); },
    reportRuntimeError: error => { runtimeErrors.push(error); },
  });
  root.setPlanModeState({ enabled: true, planFilePath: "local://owned-plan.md" });
  await root.prompt("Return the initial owned medium reply.");
  await root.waitForIdle();
  stopped(root);
  assert.equal(root.thinkingLevel, ThinkingLevel.Medium);
  root.setThinkingLevel(ThinkingLevel.Max, false);
  assert.equal(root.thinkingLevel, ThinkingLevel.Max);
  assert.equal(root.configuredThinkingLevel(), ThinkingLevel.Max);
  assert.equal(cfgDefaultThinkingLevel.get(root.settings), ThinkingLevel.Medium);
  const rootTools = new Set(root.getEnabledToolNames());
  for (const name of rootTools) assert(rootNames.has(name), `Unbounded root tool: ${name}`);
  assert(rootTools.has("write"));
  const task = root.getToolByName("task");
  assert(task);
  const pending = task.execute("owned_native_scout", {
    agent: "scout", name: "OwnedScout", task: "hello",
    solutionSpace: "Bounded fixture: read owned.txt once, return the owned reply, and do not mutate or delegate.",
  }, controller.signal, update => {
    progress.push(...((update.details as TaskToolDetails | undefined)?.progress ?? []));
  });
  void pending.catch(() => {});
  const response = await Promise.race([
    entered.promise,
    pending.then(value => {
      throw new Error(`Native task settled before its scout read continuation: ${JSON.stringify(value)}`);
    }),
  ]);
  try {
    assert(child);
    assert.equal(child.settings.getAgentDir(), agentDir);
    const file = child.sessionManager.getSessionFile();
    assert(file && file.startsWith(`${agentDir}${sep}`));
    const childTools = child.getEnabledToolNames();
    assert(childTools.includes("read"));
    for (const name of childTools) assert(rootTools.has(name), `Child widened parent tools: ${name}`);
    for (const name of ["write", "edit", "bash", "task"]) assert.equal(child.getToolByName(name), undefined);
    const input = wires[2]!.body.input;
    assert(Array.isArray(input));
    assert(input.some(value => {
      const item = object(value);
      return item.type === "function_call_output" && typeof item.output === "string" && item.output.includes(marker);
    }), "The actual contained read result did not reach the scout continuation");
  } finally {
    response.end(nativeReply());
    held = undefined;
  }
  const output = await pending;
  await root.waitForIdle();
  while (root.hasPendingAsyncWork()) await root.settleAsyncWork();
  assert.notEqual(output.isError, true, JSON.stringify(output));
  const details = output.details as TaskToolDetails | undefined;
  assert(details && details.results.length === 1);
  const settled = details.results[0]!;
  assert(child);
  assert.equal(settled.id, child.getAgentId());
  assert.equal(settled.agent, "scout");
  assert.equal(settled.exitCode, 0, settled.error);
  assert.equal(childReadCalls, 1);
  assert.equal(wireEffort(wires[1]!.body), "max", "Bundled scout dispatched medium instead of inherited max");
  assert.equal(wireEffort(wires[2]!.body), "max");
  assert.equal(servedChild?.modelIdentity, "openai-codex/gpt-6.1-sol");
  assert.equal(servedChild?.thinkingLevel, ThinkingLevel.Max);
  assert.equal(settled.resolvedModelIdentity, "openai-codex/gpt-6.1-sol");
  assert.equal(settled.resolvedThinkingLevel, ThinkingLevel.Max);
  assert.notEqual(settled.resolvedModelIsFallback, true);
  assert(progress.some(value => value.id === settled.id && value.resolvedThinkingLevel === ThinkingLevel.Max));
  await root.prompt("Return the owned parent reply at its selected max effort.");
  await root.waitForIdle();
  stopped(root);
  assert.equal(root.servingModel?.thinkingLevel, ThinkingLevel.Max);
  assert.equal(cfgDefaultThinkingLevel.get(root.settings), ThinkingLevel.Medium);
  assert.equal(wires.length, 4);
  assert.equal(wireEffort(wires[0]!.body), "medium");
  assert.equal(object(wires[3]!.body.reasoning).effort, "medium");
  assert.equal(wireEffort(wires[3]!.body), "max");
  assert((wires[3]!.body.input as unknown[]).some(value => {
    const item = object(value);
    return item.type === "configuration_update" && object(item.reasoning).effort === "max";
  }));
  for (const wire of wires) {
    assert.equal(wire.body.model, model.requestModelId ?? model.id);
    assert.equal(wire.accountId, fixtureAccountId);
  }
  assert.deepEqual(wireSelections.map(value => value.effort), ["medium", "max", "max", "max"]);
  const rows = a.rows();
  assert.deepEqual(rows.map(row => row.state), ["settled", "settled", "settled", "settled"]);
  const metadata = rows.map(row => object(JSON.parse(row.metadata)));
  const attribution = metadata.map(value => object(value.attribution));
  for (const value of metadata) { assert.equal(value.model, model.id); assert.equal(value.purpose, "turn"); }
  for (const value of attribution) {
    assert.equal(value.chatId, rootManager.getSessionId());
    assert.equal(value.provider, "openai-codex");
    assert.equal(value.purposeSource, "native-callsite");
  }
  assert.equal(attribution[3]!.agentId, attribution[0]!.agentId);
  assert.notEqual(attribution[1]!.agentId, attribution[0]!.agentId);
  for (const value of attribution.slice(1, 3)) {
    assert.equal(value.agentId, attribution[1]!.agentId);
    assert.equal(value.parentAgentId, attribution[0]!.agentId);
    assert.equal(value.sessionId, child.sessionManager.getSessionId());
    assert.equal(value.parentSessionId, rootManager.getSessionId());
    assert.equal(value.modelGrantRevision, attribution[0]!.modelGrantRevision);
  }
  assert.equal(calls, 4);
  assert.equal(modelUsage(a.db).admittedAttempts, 4);
  assert.equal(a.config.budget.maxRequests, 4);
  assert.throws(() => a.ledger.reserve({
    inputTokens: 1, outputTokens: 1, purpose: "owned-shared-cap-check", model: model.id,
  }), /Model request budget exhausted/);
  assert.equal(a.rows().length, 4);
  assert.equal(modelUsage(a.db).totalCostUsd, null);
  assert.equal(httpFailure, undefined);
  assert.deepEqual(runtimeErrors, []);
  return {
    actualNativeTask: true, scoutReplySettled: true, readonlyCapabilitySubset: true,
    rootDefaultThinking: cfgDefaultThinkingLevel.get(root.settings),
    childWireThinking: wireEffort(wires[1]!.body), childServedThinking: servedChild?.thinkingLevel,
    resultThinking: settled.resolvedThinkingLevel, nativeProgressObserved: true,
    configurationUpdateObserved: true, sharedParentAttribution: true,
    singleAuthorityExhausted: true, physicalAttempts: calls, requestCap: a.config.budget.maxRequests,
  };
}

let result: Record<string, unknown>;
try {
  if (taskScout) result = await nativeTaskScout();
  else {
  assert(rootLease);
  const root = await createNative("Main", rootManager, rootLease);
  if (scenario === "capture") {
    await root.prompt("Finish this owned engineering turn.");
    stopped(root);
    await captureSettled.promise;
    await root.abort();
    assert(capturedOwner, "The actual SDK auto-learn Agent never reached owned transport");
    const rows = a.rows();
    assert.deepEqual(rows.map(row => row.state), ["settled", "settled"]);
    assert.deepEqual(rows.map(row => object(JSON.parse(row.metadata)).purpose), ["turn", "memory"]);
    const attribution = object(object(JSON.parse(rows[1]!.metadata)).attribution);
    assert.equal(attribution.agentId, rootLease.ownerId);
    assert.equal(attribution.sessionId, rootManager.getSessionId());
    assert.notEqual(captureWireSession, rootManager.getSessionId(), "Capture must retain its detached provider session");
    assert.equal(calls, 2);
    rootLease.authorizeAccount(undefined);
    const rejected = await runNativeInference(capturedOwner, "memory", () => streamSimple(selected, { messages: [{ role: "user", content: "Repeat using the revoked captured owner", timestamp: 1 }] }, { apiKey: fixtureNativeKey }).result());
    assert.equal(rejected.stopReason, "error");
    assert.equal(calls, 2);
    assert.equal(a.rows().length, 2);
    result = { automaticCaptureSettled: true, capturedPurpose: "memory", sameParentOwnership: true, physicalAttempts: calls, revokedCapturedContextDispatched: false };
  } else if (scenario === "children") {
    await root.prompt("Return the parent engineering reply.");
    stopped(root);
    const parentRef = registry.get("Main");
    assert(parentRef && parentRef.session === root);
    const childId = "Main.OwnedChild";
    const childLease = gateway.attribution.issueChild(parentRef, guard(childId, "Main"));
    leases.push(childLease);
    const childManager = SessionManager.create(workspace, directory(join(agentDir, "child-sessions")));
    const child = await createNative(childId, childManager, childLease, root);
    await child.prompt("Return the child engineering reply.");
    stopped(child);
    const side = await child.runEphemeralTurn({ promptText: "Return the owned helper reply.", dedupeReply: false });
    assert.equal(side.assistantMessage.stopReason, "stop");
    assert.equal(side.replyText, "owned native reply");
    const rows = a.rows();
    assert.deepEqual(rows.map(row => row.state), ["settled", "settled", "settled"]);
    assert.deepEqual(rows.map(row => object(JSON.parse(row.metadata)).purpose), ["turn", "turn", "helper"]);
    const childAttribution = object(object(JSON.parse(rows[1]!.metadata)).attribution);
    const helperAttribution = object(object(JSON.parse(rows[2]!.metadata)).attribution);
    for (const value of [childAttribution, helperAttribution]) {
      assert.equal(value.agentId, childLease.ownerId);
      assert.equal(value.parentAgentId, rootLease.ownerId);
      assert.equal(value.sessionId, childManager.getSessionId());
      assert.equal(value.parentSessionId, rootManager.getSessionId());
    }
    await root.prompt("A fourth request must not obtain a fresh child budget.");
    await root.waitForIdle();
    const rejected = root.messages.findLast(value => value.role === "assistant");
    assert(rejected?.role === "assistant" && rejected.stopReason === "error");
    assert.equal(calls, 3);
    assert.equal(modelUsage(a.db).admittedAttempts, 3);
    assert.equal(modelUsage(a.db).totalCostUsd, null);
    result = { nativeChildAndHelperSettled: true, singleAuthorityExhausted: true, physicalAttempts: calls, requestCap: 3 };
  } else if (scenario === "disposers") {
    await root.prompt("Create a real persisted completed turn before native disposal.");
    stopped(root);
    const ref = registry.get("Main");
    assert(ref);
    const owner = rootLease.bind({ agentId: "Main", sessionId: rootManager.getSessionId(), generation: ref });
    const earlyFailure = new Error("owned-early-disposer"), lateFailure = new Error("owned-late-disposer");
    let earlyFd: number | undefined = openSync(join(scope, "early-resource"), "w");
    let lateFd: number | undefined = openSync(join(scope, "late-resource"), "w");
    let lateRequest: Promise<Response> | undefined;
    const closeEarly = () => { const fd = earlyFd; assert(fd !== undefined); closeSync(fd); earlyFd = undefined; assert.throws(() => fstatSync(fd), { code: "EBADF" }); };
    const closeLate = () => { const fd = lateFd; assert(fd !== undefined); closeSync(fd); lateFd = undefined; assert.throws(() => fstatSync(fd), { code: "EBADF" }); };
    root.addDisposer(() => {
      lateRequest = deniedRequest(owner);
      void lateRequest.catch(() => {});
      root.addDisposer(() => { throw lateFailure; });
      root.addDisposer(closeLate);
      throw earlyFailure;
    });
    root.addDisposer(closeEarly);
    const sessionFile = rootManager.getSessionFile();
    assert(sessionFile);
    let failure: unknown;
    try { await root.dispose({ reason: postmortem.Reason.SIGINT, drainTimeoutMs: 1000, mnemopiConsolidateTimeoutMs: 1000 }); }
    catch (error) { failure = error; }
    disposed.add(root);
    try {
      assert(failure instanceof AggregateError);
      assert(contains(failure, earlyFailure));
      assert(contains(failure, lateFailure));
      assert.equal(earlyFd, undefined);
      assert.equal(lateFd, undefined);
      assert(lateRequest);
      await assert.rejects(lateRequest, /admitted live native session|retired/);
      const entries: unknown[] = readFileSync(sessionFile, "utf8").trim().split("\n").map(line => JSON.parse(line));
      const exit = entries.map(object).find(entry => entry.type === "custom" && entry.customType === SESSION_EXIT_CUSTOM_TYPE);
      assert(exit);
      assert.equal(object(exit.data).reason, postmortem.Reason.SIGINT);
      assert.equal(calls, 1);
      assert.equal(a.rows().length, 1);
      result = { earlyAndLateResourcesClosed: true, bothFailuresPreserved: true, disposedOwnerDispatched: false, persistedExitReason: object(exit.data).reason, physicalAttempts: calls };
    } finally {
      if (earlyFd !== undefined) closeSync(earlyFd);
      if (lateFd !== undefined) closeSync(lateFd);
    }
  } else throw new Error("Unknown native ownership scenario");
  }
  assert.equal(externalFetches, 0);
  console.log(`NATIVE_OWNERSHIP_RESULT ${JSON.stringify({ provenance: "owned-http-and-native-sdk-engineering", providerInferenceExecuted: false, externalFetches, ...result })}`);
} finally {
  const errors: unknown[] = [];
  try { await closeTask?.(); } catch (error) { errors.push(error); }
  for (const session of sessions.reverse()) {
    if (disposed.has(session)) continue;
    try { await session.dispose(); } catch (error) { errors.push(error); }
  }
  for (const lease of leases) lease.close();
  try { await auth.dispose(); } catch (error) { errors.push(error); }
  try { uninstall(); } catch (error) { errors.push(error); }
  const closed = Promise.withResolvers<void>();
  server.close(error => error ? closed.reject(error) : closed.resolve());
  try { await closed.promise; } catch (error) { errors.push(error); }
  a.close();
  globalThis.fetch = originalFetch;
  process.chdir(ROOT);
  if (taskScout) {
    try { rmSync(workspace, { recursive: true, force: true }); }
    catch (error) { errors.push(error); }
  }
  if (errors.length) throw new AggregateError(errors, "Native ownership fixture cleanup failed");
}
