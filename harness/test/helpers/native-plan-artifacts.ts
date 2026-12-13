import assert from "node:assert/strict";
import { existsSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import { directory, isolateProcess, newId, ROOT, STATE } from "../../src/paths";
import type { ToolSession } from "@oh-my-pi/pi-coding-agent/tools";

isolateProcess();
const id = newId("plan_bridge");
const scope = directory(join(STATE, "tests", id));
const agentDir = directory(join(scope, "agent"));
const workspace = directory(join(ROOT, "harness/workspaces", id));
process.env.PI_CODING_AGENT_DIR = agentDir;
process.env.PI_REQUEST_COMPRESSION = "0";
process.chdir(directory(join(agentDir, "bootstrap")));

const { AuthStorage } = await import("@oh-my-pi/pi-ai");
const { installInferenceTransportPolicy } = await import("@oh-my-pi/pi-ai/utils/transport-fetch");
const { AgentRegistry, ModelRegistry, SessionManager, Settings, createAgentSession } = await import("@oh-my-pi/pi-coding-agent");
const { createWorkspaceUserExecutionHost, WORKSPACE_TOOL_PROVENANCE } = await import("../../src/workspace-tools");
const { JournalWorkspace } = await import("../../src/workbench-workspace");
const { spawnIsolatedWorker } = await import("../../src/worker-isolation");
const { quotePosixArgv } = await import("@oh-my-pi/pi-coding-agent/utils/shell-quote");
let session: Awaited<ReturnType<typeof createAgentSession>>["session"] | undefined;
let adapter: Awaited<ReturnType<typeof JournalWorkspace.open>> | undefined;
let auth: Awaited<ReturnType<typeof AuthStorage.create>> | undefined;
let native: ToolSession | undefined;
let primary: unknown;
let proof: Record<string, unknown> | undefined;
let firstWorker: ReturnType<typeof spawnIsolatedWorker> | undefined;
let latestWorker: ReturnType<typeof spawnIsolatedWorker> | undefined;
let firstWorkerClosed = false;
let modelTransportAttempts = 0;
const removeInferencePolicy = installInferenceTransportPolicy({
  allowWebSockets: () => false,
  dispatch: async () => {
    modelTransportAttempts++;
    throw new Error("Native plan/cancellation fixture forbids model transport");
  },
});
try {
  auth = await AuthStorage.create(join(agentDir, "auth.db"));
  await auth.credentials.reload();
  const settings = Settings.isolated({
    "memory.backend": "off", "autolearn.enabled": false, "retry.enabled": false,
    "compaction.enabled": false, "includeWorkspaceTree": false,
    "secrets.enabled": false, "images.urls.enabled": false,
  });
  const registry = new ModelRegistry(auth, join(agentDir, "models.yml"), {
    ignoreLocalModelConfig: true, settings, cacheDbPath: join(agentDir, "models.db"),
  });
  const manager = SessionManager.create(workspace, directory(join(agentDir, "sessions")));
  await manager.ensureOnDisk();
  const memory = directory(join(agentDir, "owned-memory"));
  const makeGrant = async (value: ToolSession, current: () => void) => {
    const artifactManager = value.getArtifactManager?.();
    assert(artifactManager);
    const artifacts = directory(artifactManager.dir);
    return {
      privateRoot: agentDir,
      artifactDirectories: [artifacts],
      localArtifactsDirectory: artifacts,
      memoryRoot: memory,
      assertCurrent() {
        current();
        assert.equal(value.getSessionId?.(), manager.getSessionId());
        assert.notEqual(value.isDisposed?.(), true);
      },
    };
  };
  adapter = await JournalWorkspace.open({
    workspace,
    startupTimeoutMs: 10000,
    requestTimeoutMs: 15000,
    maxExecutionMs: 120000,
    spawnWorker: options => {
      const worker = spawnIsolatedWorker(options);
      latestWorker = worker;
      if (!firstWorker) {
        firstWorker = worker;
        worker.process.once("close", () => { firstWorkerClosed = true; });
      }
      return worker;
    },
  }, id, makeGrant);
  const created = await createAgentSession({
    cwd: workspace, agentDir, settings, authStorage: auth, modelRegistry: registry,
    sessionManager: manager,
    userExecution: createWorkspaceUserExecutionHost(adapter),
    agentRegistry: new AgentRegistry(), agentId: "Main", toolNames: [], restrictToolNames: true,
    agentDefinitions: [], skills: [], rules: [], contextFiles: [], promptTemplates: [],
    slashCommands: [], extensions: [], disableExtensionDiscovery: true,
    enableMCP: false, enableLsp: false, enableIrc: false, autoTitle: false,
    cacheWarming: false, bindProcessState: false, skipPythonPreflight: true,
    allowSessionModelFallback: false, spawns: "",
    attachHostTools: async value => {
      native = value;
      await adapter!.attachHostSession(value, await makeGrant(value, () => {
        assert.equal(value.getSessionId?.(), manager.getSessionId());
        assert.notEqual(value.isDisposed?.(), true);
      }));
    },
  });
  session = created.session;
  assert(native);
  const artifacts = directory(native.getArtifactManager!().dir);
  const planUri = "local://PLAN.md";
  session.setPlanModeState({ enabled: true, planFilePath: planUri });
  session.setPlanProposalHandler(title => session!.preparePlanForReview(title));
  const invoke = async (name: string, params: Record<string, unknown>) => {
    const tool = adapter!.tools.find(value => value.name === name);
    assert(tool);
    const result = await tool.execute(randomUUID(), params, undefined, undefined, undefined as never);
    assert.notEqual(result.isError, true, JSON.stringify(result));
    return result;
  };
  await invoke("write", { path: planUri, content: "# Owned plan\nBefore\n" });
  const before = await invoke("read", { path: planUri });
  const text = before.content.filter(value => value.type === "text").map(value => value.text).join("\n");
  const header = text.match(/\[([^\]\n]+#[0-9A-Fa-f]{4})\]/)?.[0];
  assert(header, text);
  assert(header.startsWith(`[${planUri}#`), header);
  await invoke("edit", { input: `*** Begin Patch\n${header}\nPUT 2.=2:\n+After\n*** End Patch` });

  const expectedPlan = "# Owned plan\nAfter\n";
  const workspaceBytes = `Owned workspace witness ${id}\n`;
  writeFileSync(join(workspace, "after-cancel.txt"), workspaceBytes);
  const sessionId = session.sessionManager.getSessionId();
  const sessionFile = session.sessionManager.getSessionFile();
  const readTool = adapter.tools.find(tool => tool.name === "read");
  assert(readTool);
  const oldProof: unknown = Reflect.get(readTool, WORKSPACE_TOOL_PROVENANCE);
  assert(oldProof !== null && typeof oldProof === "object" &&
    "scopeId" in oldProof && typeof oldProof.scopeId === "string");
  const oldScopeId = oldProof.scopeId;

  const checkLock = (expected: number, name = "cancel-owned.lock"): void => {
    const probe = spawnSync("/usr/bin/flock", [
      "--exclusive", "--nonblock", "--conflict-exit-code", "73",
      "--", join(workspace, name), "/bin/true",
    ], { encoding: "utf8", timeout: 5000 });
    if (probe.error) throw probe.error;
    assert.equal(probe.status, expected, probe.stderr);
  };

  // Keep the edited private plan on disk while cancelling a real user command,
  // then re-enter planning without changing the native journal or artifact root.
  session.setPlanModeState(undefined);
  const ready = Promise.withResolvers<void>();
  const readinessDeadline = setTimeout(
    () => ready.reject(new Error("Owned native bash did not become ready")),
    10000,
  );
  let chunks = "";
  const running = session.executeBash(quotePosixArgv([
    "/usr/bin/flock", "--exclusive", "--nonblock", "--no-fork", "--",
    "cancel-owned.lock", "/bin/sh", "-c",
    "printf x >> cancel-executions; printf 'CANCEL_READY\\n'; " +
      "/bin/sleep 90; : > cancel-finished",
  ]), chunk => {
    chunks += chunk;
    if (chunks.includes("CANCEL_READY")) ready.resolve();
  });
  const outcome = running.then(
    result => ({ result }),
    (error: unknown) => ({ error }),
  );
  void outcome.then(value => ready.reject("error" in value
    ? value.error
    : new Error(`Native bash ended before cancellation readiness: ${value.result.output.slice(-4096)}`)));
  try {
    await ready.promise;
    checkLock(73);
    assert.equal(session.isBashRunning, true);
    session.abortBash();
    const cancelled = await outcome;
    if ("error" in cancelled) throw cancelled.error;
    assert.equal(cancelled.result.cancelled, true);
    assert.equal(cancelled.result.exitCode, undefined);
    assert(cancelled.result.output.includes("CANCEL_READY"));

    // Check the settlement boundary before any new facade operation: a lazy
    // recovery performed by the following read must not make this test pass.
    assert.equal(firstWorkerClosed, true, "Original isolation owner was not reaped at cancellation settlement");
    checkLock(0);
    assert.equal(existsSync(join(workspace, "cancel-finished")), false);
    const replacementProof: unknown = Reflect.get(readTool, WORKSPACE_TOOL_PROVENANCE);
    assert(replacementProof !== null && typeof replacementProof === "object" &&
      "scopeId" in replacementProof && typeof replacementProof.scopeId === "string");
    assert.notEqual(replacementProof.scopeId, oldScopeId);
  } finally {
    clearTimeout(readinessDeadline);
    session.abortBash();
    await outcome;
  }

  // Exercise the separate owned proc:// kill acknowledgment path. Use the
  // genuine mirrored job ID, not a fabricated ID or an unscoped broker call.
  const serviceName = "proc-recovery";
  const serviceSource = [
    "const fs=require('node:fs');",
    "fs.appendFileSync('proc-executions','x');",
    "console.log('PROC_RECOVERY_READY');",
    "process.stdin.resume();",
  ].join("");
  const startedService = await invoke("bash", {
    name: serviceName,
    pty: false,
    command: quotePosixArgv([
      "/usr/bin/flock", "--exclusive", "--nonblock",
      "--conflict-exit-code", "73", "--no-fork", "--",
      "proc-owned.lock", realpathSync(process.execPath),
      "--no-env-file", "--no-install", "--config=/dev/null",
      "-e", serviceSource,
    ]),
    ready: { log: "PROC_RECOVERY_READY", timeout: 10 },
  });
  const service: unknown = startedService.details?.service;
  assert(service !== null && typeof service === "object" &&
    "ready" in service && service.ready === true &&
    "state" in service && service.state === "ready",
    JSON.stringify(startedService));
  checkLock(73, "proc-owned.lock");

  const ownerId = native.getAgentId?.();
  assert(ownerId);
  assert(native.asyncJobManager);
  const ownedServiceJobs = native.asyncJobManager.getAllJobs({ ownerId })
    .filter(job => job.label === `service ${serviceName}` &&
      job.status === "running");
  assert.equal(ownedServiceJobs.length, 1);
  const serviceJobId = ownedServiceJobs[0]!.id;
  const serviceOwner = latestWorker;
  assert(serviceOwner);
  let serviceOwnerClosed = false;
  serviceOwner.process.once("close", () => { serviceOwnerClosed = true; });
  const serviceProof: unknown = Reflect.get(readTool, WORKSPACE_TOOL_PROVENANCE);
  assert(serviceProof !== null && typeof serviceProof === "object" &&
    "scopeId" in serviceProof && typeof serviceProof.scopeId === "string");
  const serviceScopeId = serviceProof.scopeId;

  const stoppedService = await invoke("write", {
    path: `proc://${serviceJobId}/kill`,
  });
  const stopAcknowledgment: unknown = stoppedService.details?.proc;
  assert(stopAcknowledgment !== null &&
    typeof stopAcknowledgment === "object" &&
    "action" in stopAcknowledgment &&
    stopAcknowledgment.action === "stop",
    JSON.stringify(stoppedService));

  // Check before another operation could repair the facade lazily.
  assert.equal(serviceOwnerClosed, true,
    "Owned proc cancellation settled before its isolation owner closed");
  checkLock(0, "proc-owned.lock");
  const procReplacementProof: unknown =
    Reflect.get(readTool, WORKSPACE_TOOL_PROVENANCE);
  assert(procReplacementProof !== null &&
    typeof procReplacementProof === "object" &&
    "scopeId" in procReplacementProof &&
    typeof procReplacementProof.scopeId === "string");
  assert.notEqual(procReplacementProof.scopeId, serviceScopeId);
  await assert.rejects(invoke("read", {
    path: `proc://${serviceJobId}`,
  }));

  session.setPlanModeState({ enabled: true, planFilePath: planUri });
  const after = await invoke("read", { path: `${planUri}:raw` });
  const edited = after.content.filter(value => value.type === "text").map(value => value.text).join("\n");
  assert(edited.includes(expectedPlan), edited);
  assert(!edited.includes("Before"), edited);
  const ordinary = await invoke("read", { path: "after-cancel.txt:raw" });
  assert(ordinary.content.some(value => value.type === "text" && value.text.includes(workspaceBytes)));

  // These authority checks now exercise the replacement, not only the worker
  // that existed before cancellation.
  await assert.rejects(invoke("write", { path: "forbidden-workspace.txt", content: "not-authorized" }));
  assert.equal(existsSync(join(workspace, "forbidden-workspace.txt")), false);
  await assert.rejects(invoke("write", { path: "xd://arbitrary", content: "not-authorized" }));
  const proposal = await invoke("write", { path: "xd://propose", content: "Owned plan" });
  const prepared = await session.preparePlanForReview("Owned plan");
  assert.equal(prepared.details?.planExists, true);
  assert.equal(prepared.details?.planFilePath, planUri);

  const shell = await session.executeBash(quotePosixArgv([
    "/bin/sh", "-c", "/bin/cat -- after-cancel.txt; exit 7",
  ]));
  assert.equal(shell.exitCode, 7);
  assert.equal(shell.cancelled, false);
  assert(shell.output.includes(workspaceBytes), shell.output);
  assert.equal(readFileSync(join(workspace, "cancel-executions"), "utf8"), "x",
    "Cancelled command was replayed");
  assert.equal(readFileSync(join(workspace, "proc-executions"), "utf8"), "x",
    "Cancelled owned service was replayed");
  assert.equal(existsSync(join(workspace, "cancel-finished")), false);
  checkLock(0);
  checkLock(0, "proc-owned.lock");
  assert.equal(session.sessionManager.getSessionId(), sessionId);
  assert.equal(session.sessionManager.getSessionFile(), sessionFile);
  assert.equal(native.getArtifactManager!().dir, artifacts);

  proof = { privatePlanWriteReadHashlineEdit: true, workspaceWriteDenied: true,
    unknownDeviceDenied: true, nativePlanReviewValidated: prepared.details,
    actualProposeEnvelope: proposal.details, operatorAuthoredPlan: true,
    modelGeneratedPlan: false, realProviderInferenceExecuted: false,
    nativeUserBashCancelled: true, cancellationOwnerAndDescendantsReaped: true,
    replacementProvenanceVisibleAtSettlement: true,
    privatePlanAndWorkspaceReadAfterCancellation: true,
    nativeUserBashAfterCancellation: true, sameNativeSessionAndArtifactRoot: true,
    ownedProcCancellationRecovered: true, staleOwnedProcDenied: true,
    cancelledCommandExecutions: 1, cancelledServiceExecutions: 1,
    modelTransportAttempts };
} catch (error) { primary = error; }
finally {
  const failures: unknown[] = primary === undefined ? [] : [primary];
  if (session) { session.setPlanProposalHandler(null); session.setPlanModeState(undefined); }
  for (const close of [() => adapter?.close(), () => session?.dispose(), () => auth?.dispose()]) {
    try { await close(); } catch (error) { failures.push(error); }
  }
  try { assert.equal(modelTransportAttempts, 0, "Fixture attempted model transport"); }
  catch (error) { failures.push(error); }
  try { removeInferencePolicy(); } catch (error) { failures.push(error); }
  rmSync(scope, { recursive: true, force: true });
  rmSync(workspace, { recursive: true, force: true });
  if (failures.length) {
    for (const error of failures) console.error(Bun.inspect(error, { depth: 8 }));
    throw new AggregateError(failures, "Owned native plan artifact regression failed");
  }
}
assert(proof);
console.log(`NATIVE_PLAN_ARTIFACT_RESULT ${JSON.stringify({ ...proof, cleanupConfirmed: true })}`);
