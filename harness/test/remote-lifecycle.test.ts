import { afterEach, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline";
import type { BashResult } from "@oh-my-pi/pi-coding-agent/exec/bash-executor";
import { ownRemoteProcess, type RemoteProcess } from "../src/remote-workspace";
import { createWorkspaceTools } from "../src/workspace-tools";
import { JournalWorkspace } from "../src/workbench-workspace";
import type { IsolatedWorker, IsolatedWorkerOptions } from "../src/worker-isolation";
import { directory, newId, ROOT, STATE } from "../src/paths";

const owned: RemoteProcess[] = [];
const directories: string[] = [];
const linuxTest = process.platform === "linux" ? test : test.skip;

afterEach(async () => {
  const failures: unknown[] = [];
  for (const remote of owned.splice(0)) {
    try {
      remote.stop();
      await remote.exited;
    } catch (error) { failures.push(error); }
  }
  for (const path of directories.splice(0)) {
    try { rmSync(path, { recursive: true, force: true }); }
    catch (error) { failures.push(error); }
  }
  if (failures.length) throw new AggregateError(failures, "Owned remote-lifecycle fixture cleanup failed");
});

async function rejection(promise: Promise<unknown>): Promise<unknown> {
  try { await promise; }
  catch (error) { return error; }
  throw new Error("Expected lifecycle rejection");
}

function contains(error: unknown, expected: unknown): boolean {
  return error === expected ||
    error instanceof AggregateError && error.errors.some(value => contains(value, expected));
}

function hasAbort(error: unknown): boolean {
  return error instanceof Error && error.name === "AbortError" ||
    error instanceof AggregateError && error.errors.some(hasAbort);
}

function nativeCancellation(error: unknown): BashResult | undefined {
  if (error instanceof Error) {
    const cause = error.cause;
    if (cause !== null && typeof cause === "object" &&
        "cancelled" in cause && cause.cancelled === true &&
        "output" in cause && typeof cause.output === "string") {
      return cause as BashResult;
    }
  }
  if (error instanceof AggregateError) {
    for (const nested of error.errors) {
      const found = nativeCancellation(nested);
      if (found) return found;
    }
  }
  return undefined;
}

function environment(home: string): NodeJS.ProcessEnv {
  return { PATH: "/usr/local/bin:/usr/bin:/bin", HOME: home, LANG: "C" };
}

function processFixture(
  ending: "zero" | "nonzero" | "signal" | "held",
  requireSuccessfulExit = true,
) {
  const scope = directory(join(STATE, "tests", newId("remote_lifecycle")));
  directories.push(scope);
  const source = `
    process.stdin.resume();
    const timer = setInterval(() => {}, 1000);
    ${ending === "held"
      ? "process.on('SIGTERM', () => process.exit(0));"
      : ""}
    process.stdin.on('end', () => {
      ${ending === "held"
        ? ""
        : ending === "signal"
          ? "process.kill(process.pid, 'SIGTERM');"
          : `clearInterval(timer); process.exitCode = ${ending === "zero" ? 0 : 23};`}
    });
    process.stdout.write('OWNED_READY\\n');
  `;
  const child = spawn(process.execPath, [
    "--no-env-file", "--no-install", "--config=/dev/null", "--eval", source,
  ], { cwd: ROOT, stdio: ["pipe", "pipe", "pipe"], env: environment(directory(join(scope, "home"))) });
  const remote = ownRemoteProcess(child, requireSuccessfulExit);
  owned.push(remote);
  child.stderr.resume();
  const ready = Promise.withResolvers<void>();
  const lines = createInterface({ input: child.stdout, terminal: false });
  lines.once("line", line => {
    if (line === "OWNED_READY") ready.resolve();
    else ready.reject(new Error("Invalid owned-process readiness"));
    lines.close();
    child.stdout.resume();
  });
  child.once("error", ready.reject);
  child.once("close", () => ready.reject(new Error("Owned process ended before readiness")));
  return { child, remote, ready: ready.promise };
}

test("only a clean worker-owner exit confirms reaping; control-service status handling is unchanged", async () => {
  for (const ending of ["zero", "nonzero", "signal"] as const) {
    const fixture = processFixture(ending);
    await fixture.ready;
    fixture.remote.stop();
    await fixture.remote.exited;
    if (ending === "zero") {
      await fixture.remote.reaped;
      expect(fixture.child.exitCode).toBe(0);
      expect(fixture.child.signalCode).toBeNull();
      expect(fixture.remote.cleanupError).toBeUndefined();
    } else {
      const error = await rejection(fixture.remote.reaped);
      expect(error).toBe(fixture.remote.cleanupError);
      expect(String(error)).toContain("reap was not confirmed");
    }
  }

  const control = processFixture("nonzero", false);
  await control.ready;
  control.remote.stop();
  await control.remote.exited;
  await control.remote.reaped;
  expect(control.child.exitCode).toBe(23);
  expect(control.remote.cleanupError).toBeUndefined();
}, 15000);

test("forced transport termination remains unconfirmed even when its SIGTERM handler exits zero", async () => {
  const fixture = processFixture("held");
  await fixture.ready;
  fixture.remote.stop();
  fixture.remote.stop();
  await fixture.remote.exited;
  expect(fixture.child.exitCode).toBe(0);
  expect(fixture.child.signalCode).toBeNull();
  const error = await rejection(fixture.remote.reaped);
  expect(error).toBe(fixture.remote.cleanupError);
  expect(String(error)).toContain("required forced termination");
}, 15000);

interface WorkerOwner {
  worker: IsolatedWorker;
  remote: RemoteProcess;
  finalized(): boolean;
}

function workerOwner(options: IsolatedWorkerOptions, mode: "normal" | "held"): WorkerOwner {
  const scope = directory(join(STATE, "tests", newId("workspace_owner")));
  directories.push(scope);
  const child: ChildProcessWithoutNullStreams = spawn(process.execPath, [
    "--no-env-file", "--no-install", "--config=/dev/null",
    join(ROOT, "harness/test/helpers/workspace-owner.ts"),
    JSON.stringify({
      workspace: options.workspace,
      workspaceAccess: options.workspaceAccess,
      guestWorkspace: options.guestWorkspace,
      executable: options.executable,
      args: options.args,
      readOnlyPaths: options.readOnlyPaths,
      env: options.env,
      timeoutMs: options.timeoutMs,
      maxOutputBytes: options.maxOutputBytes,
    }),
    mode,
  ], { cwd: ROOT, stdio: ["pipe", "pipe", "pipe"], env: environment(directory(join(scope, "home"))) });
  const remote = ownRemoteProcess(child);
  owned.push(remote);
  let diagnostics = "";
  child.stderr.on("data", (chunk: Buffer) => {
    diagnostics = (diagnostics + chunk.toString("utf8")).slice(-8192);
  });
  return {
    remote,
    finalized: () => diagnostics.includes("OWNED_WORKER_REAPED "),
    worker: {
      process: child,
      isolation: "linux-bwrap",
      dispose: remote.stop,
      reaped: remote.reaped,
    },
  };
}

function workspace(): string {
  const path = directory(join(ROOT, "harness/workspaces", newId("remote_reap")));
  directories.push(path);
  return path;
}

linuxTest("a real contained native cancellation succeeds when its owner finalizes cleanly", async () => {
  const root = workspace();
  let owner: WorkerOwner | undefined;
  const adapter = await createWorkspaceTools({
    workspace: root,
    spawnWorker: options => (owner = workerOwner(options, "normal")).worker,
  });
  const controller = new AbortController();
  const ready = Promise.withResolvers<void>();
  let chunks = "";
  const timer = setTimeout(() => ready.reject(new Error("Native Bash did not become ready")), 15000);
  const running = adapter.executeBash("printf 'OWNED_READY\\n'; /bin/sleep 30", {
    signal: controller.signal,
    onChunk: chunk => {
      chunks += chunk;
      if (chunks.includes("OWNED_READY")) ready.resolve();
    },
  });
  const outcome = running.then(result => ({ result }), (error: unknown) => ({ error }));
  void outcome.then(value => ready.reject("error" in value ? value.error : new Error("Bash ended before cancellation")));
  try {
    await ready.promise;
    controller.abort();
    const value = await outcome;
    if ("error" in value) throw value.error;
    expect(value.result.cancelled).toBe(true);
    expect(value.result.output).toContain("OWNED_READY");
    await owner!.remote.reaped;
    expect(owner!.finalized()).toBe(true);
    expect(owner!.remote.child.exitCode).toBe(0);
    await adapter.close();
  } finally {
    clearTimeout(timer);
    controller.abort();
    await adapter.close();
  }
}, 60000);

linuxTest("unconfirmed owner teardown preserves native cancellation evidence and forbids eager replacement", async () => {
  const root = workspace();
  const owners: WorkerOwner[] = [];
  const journal = await JournalWorkspace.open({
    workspace: root,
    spawnWorker: options => {
      const owner = workerOwner(options, "held");
      owners.push(owner);
      return owner.worker;
    },
  }, randomUUID(), async () => {
    throw new Error("Standalone lifecycle fixture must not acquire native private grants");
  });
  const controller = new AbortController();
  const ready = Promise.withResolvers<void>();
  let chunks = "";
  const timer = setTimeout(() => ready.reject(new Error("Native Bash did not become ready")), 15000);
  const running = journal.executeBash(
    "printf x >> executions; printf 'OWNED_READY\\n'; /bin/sleep 30",
    {
      signal: controller.signal,
      onChunk: chunk => {
        chunks += chunk;
        if (chunks.includes("OWNED_READY")) ready.resolve();
      },
    },
  );
  const outcome = running.then(result => ({ result }), (error: unknown) => ({ error }));
  void outcome.then(value => ready.reject("error" in value ? value.error : new Error("Bash ended before cancellation")));
  try {
    await ready.promise;
    controller.abort();
    const value = await outcome;
    if (!("error" in value)) throw new Error("Unconfirmed reaping returned cancellation success");
    const owner = owners[0]!;
    const ownershipError = owner.remote.cleanupError;
    expect(ownershipError).toBeInstanceOf(Error);
    expect(String(ownershipError)).toContain("required forced termination");
    expect(owner.remote.child.exitCode).toBe(0);
    expect(owner.finalized()).toBe(true);
    expect(hasAbort(value.error)).toBe(true);
    expect(contains(value.error, ownershipError)).toBe(true);
    const native = nativeCancellation(value.error);
    expect(native?.cancelled).toBe(true);
    expect(native?.exitCode).toBeUndefined();
    expect(native?.output).toContain("OWNED_READY");
    expect(owners).toHaveLength(1);
    expect(readFileSync(join(root, "executions"), "utf8")).toBe("x");

    const later = await rejection(journal.executeBash("printf forbidden > replacement-ran"));
    expect(contains(later, ownershipError)).toBe(true);
    expect(owners).toHaveLength(1);
    expect(existsSync(join(root, "replacement-ran"))).toBe(false);
    const closeError = await rejection(journal.close());
    expect(contains(closeError, ownershipError)).toBe(true);
  } finally {
    clearTimeout(timer);
    controller.abort();
    // The expected ownership rejection is asserted above. Always initiate
    // actual cleanup as well when an earlier assertion fails.
    await journal.close().catch(() => {});
  }
}, 60000);
