import { afterEach, expect, jest, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { initialChatConfig } from "../src/chat-config";
import { RemoteModelLedger } from "../src/remote-ledger";
import type { ModelRunGrant } from "../src/model-ledger";
import { directory, newId, ROOT, STATE, writeJson } from "../src/paths";

interface Fixture {
  child: ChildProcessWithoutNullStreams;
  exited: Promise<{ code: number | null; signal: NodeJS.Signals | null }>;
  stop(): void;
  profileId: string;
  ledger?: RemoteModelLedger;
}
const fixtures: Fixture[] = [];
const directories: string[] = [];
const linuxTest = process.platform === "linux" ? test : test.skip;
afterEach(async () => {
  const failures: unknown[] = [];
  for (const fixture of fixtures.splice(0)) {
    fixture.ledger?.close();
    fixture.stop();
    const timer = setTimeout(() => {
      failures.push(new Error("Owned usage authority required forced termination"));
      fixture.child.kill("SIGKILL");
    }, 5000);
    try {
      const exit = await fixture.exited;
      if (exit.code !== 0 || exit.signal !== null) failures.push(new Error(`Owned usage authority did not close cleanly: ${JSON.stringify(exit)}`));
    } catch (error) { failures.push(error); }
    finally { clearTimeout(timer); }
  }
  for (const path of directories.splice(0)) try { rmSync(path, { recursive: true, force: true }); } catch (error) { failures.push(error); }
  if (failures.length) throw new AggregateError(failures, "Owned usage transport cleanup failed");
});

function fixture(malformed: boolean | string = false): Fixture {
  const id = newId("ledger_protocol");
  const scope = directory(join(STATE, "tests", id));
  const workspace = join(ROOT, "harness/workspaces", id);
  const config = initialChatConfig(workspace);
  config.profileId = `test-${randomUUID().replaceAll("-", "")}`;
  config.budget = { maxRequests: 2, maxOutputTokens: 20, maxTotalTokens: 100 };
  const configPath = join(scope, "config.json");
  writeJson(configPath, config);
  directories.push(scope, workspace, join(STATE, "interactive/profiles", config.profileId));
  const malformedSource = `let pending='';process.stdin.setEncoding('utf8');process.stdin.on('data',chunk=>{pending+=chunk;let end;while((end=pending.indexOf('\\n'))>=0){const request=JSON.parse(pending.slice(0,end));pending=pending.slice(end+1);process.stdout.write(JSON.stringify({id:request.id,ok:false,error:null})+'\\n');}});process.stdin.on('end',()=>process.exit(0));`;
  const child = spawn(process.execPath, ["--no-env-file", "--no-install", "--config=/dev/null",
    ...(malformed ? ["--eval", typeof malformed === "string" ? malformed : malformedSource] : [join(ROOT, "harness/test/helpers/model-ledger-authority.ts"), configPath])], {
    cwd: ROOT, stdio: ["pipe", "pipe", "pipe"],
    env: { PATH: "/usr/local/bin:/usr/bin:/bin", HOME: directory(join(scope, "home")), LANG: "C" },
  });
  const closed = Promise.withResolvers<{ code: number | null; signal: NodeJS.Signals | null }>();
  child.once("error", closed.reject);
  child.once("close", (code, signal) => closed.resolve({ code, signal }));
  // Drain only; the authority and malformed producer contain no credential capability.
  child.stderr.resume();
  let stopped = false;
  const value: Fixture = { child, exited: closed.promise, profileId: config.profileId, stop() {
    if (stopped) return;
    stopped = true;
    child.stdin.end();
  } };
  fixtures.push(value);
  return value;
}
function client(value: Fixture): RemoteModelLedger {
  return value.ledger = new RemoteModelLedger({ openLedger: () => ({ process: value.child, close: value.stop }) });
}
function grant(profileId: string): ModelRunGrant {
  return { schemaVersion: 1, runId: newId("run"), chatId: "owned-native-chat", approvalId: newId("approval"),
    authProfileId: profileId, authAccountTag: "a".repeat(64), configDigest: "b".repeat(64), approvedConfigDigest: "c".repeat(64),
    provider: "openai-codex", model: "gpt-6.1-sol", timeoutMs: 1000,
    budget: { maxRequests: 2, maxOutputTokens: 20, maxTotalTokens: 100 } };
}

linuxTest("an acknowledged read-before-open rejection leaves actual main and research sharing one durable cap", async () => {
  const owned = fixture(), ledger = client(owned), approved = grant(owned.profileId);
  await expect(ledger.readRun(approved.runId, 1)).rejects.toBeInstanceOf(Error);
  const main = await ledger.reserve({ inputTokens: 20, outputTokens: 20, purpose: "turn", model: approved.model });
  await ledger.settle(main.id, { inputTokens: 10, outputTokens: 5 });
  await ledger.openRun(approved, 1);
  const run = await ledger.reserve({ inputTokens: 20, outputTokens: 20, purpose: "turn", model: approved.model,
    transport: "injected-host-fixture", attribution: { chatId: approved.chatId, runId: approved.runId, runGeneration: 1,
      provider: approved.provider, agentId: "owned-research-owner", nativeInvocationId: randomUUID(),
      purposeSource: "native-callsite", modelGrantRevision: 1 } });
  await ledger.settle(run.id, { inputTokens: 8, outputTokens: 3 });
  const snapshot = await ledger.closeRun(approved.runId, 1);
  expect(snapshot.closed).toBe(true);
  expect(snapshot.attempts.map(value => value.id)).toEqual([run.id]);
  expect(await ledger.usage()).toMatchObject({ admittedAttempts: 2, observedInputTokens: 18,
    observedOutputTokens: 8, heldReservationTokens: 0, totalCostUsd: null });
  await expect(ledger.reserve({ inputTokens: 1, outputTokens: 1, purpose: "turn", model: approved.model })).rejects.toBeInstanceOf(Error);
  expect((await ledger.usage()).admittedAttempts).toBe(2);
}, 15000);

test("malformed rejection settles every outstanding consumer instead of stranding a reserve promise", async () => {
  const owned = fixture(true), ledger = client(owned);
  const settled = await Promise.allSettled([
    ledger.reserve({ inputTokens: 1, outputTokens: 1, purpose: "turn", model: "owned-protocol-model" }), ledger.usage(),
  ]);
  expect(settled.map(value => value.status)).toEqual(["rejected", "rejected"]);
  await expect(ledger.usage()).rejects.toBeInstanceOf(Error);
}, 5000);

linuxTest("actual authority rejects extra ownership and array-valued provenance without creating attempts", async () => {
  const owned = fixture();
  const lines = createInterface({ input: owned.child.stdout, terminal: false });
  const iterator = lines[Symbol.asyncIterator]();
  const request = async (op: string, args: Record<string, unknown>) => {
    const id = randomUUID(), next = iterator.next();
    owned.child.stdin.write(JSON.stringify({ schemaVersion: 1, id, op, args }) + "\n");
    const received = await next;
    if (received.done) throw new Error("Actual usage authority ended before its response");
    const parsed: unknown = JSON.parse(received.value);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Invalid actual authority response");
    const value = parsed as Record<string, unknown>;
    expect(value.id).toBe(id);
    return value;
  };
  try {
    const state = await request("stateOf", { attemptId: newId("attempt"), ownerId: "unapproved-owner" });
    expect(state.ok).toBe(false);
    const reserve = await request("reserve", { inputTokens: 1, outputTokens: 1, purpose: "turn",
      model: "owned-protocol-model", transport: ["native-node-http"] });
    expect(reserve.ok).toBe(false);
    const usage = await request("usage", {});
    expect(usage.ok).toBe(true);
    expect(usage.value).toMatchObject({ admittedAttempts: 0, heldReservationTokens: 0 });
  } finally { lines.close(); }
}, 10000);

for (const operation of ["usage", "stateOf", "readRun"] as const) {
  linuxTest(`a late ${operation} read cannot revoke an independent real reservation`, async () => {
    const owned = fixture(), ledger = client(owned), approved = grant(owned.profileId);
    await ledger.usage();
    if (operation === "readRun") await ledger.openRun(approved, 1);
    owned.child.stdout.pause();
    jest.useFakeTimers();
    try {
      const read = operation === "usage" ? ledger.usage()
        : operation === "stateOf" ? ledger.stateOf(newId("attempt"))
        : ledger.readRun(approved.runId, 1);
      const readOutcome = read.then(value => ({ value }), (error: unknown) => ({ error }));
      jest.advanceTimersByTime(8000);
      const reservation = ledger.reserve({ inputTokens: 20, outputTokens: 20,
        purpose: "turn", model: "owned-protocol-model" })
        .then(value => ({ value }), (error: unknown) => ({ error }));
      jest.advanceTimersByTime(7000);
      const expired = await readOutcome;
      if (!("error" in expired)) throw new Error("Expired read returned a current result");
      expect(expired.error).toBeInstanceOf(Error);

      // The real authority's late read and mutation replies now share the pipe.
      owned.child.stdout.resume();
      const admitted = await reservation;
      if ("error" in admitted) throw admitted.error;
      await ledger.settle(admitted.value.id, { inputTokens: 10, outputTokens: 5 });
      expect(await ledger.usage()).toMatchObject({
        admittedAttempts: 1, observedInputTokens: 10,
        observedOutputTokens: 5, heldReservationTokens: 0,
      });
      const second = await ledger.reserve({ inputTokens: 1, outputTokens: 1,
        purpose: "turn", model: "owned-protocol-model" });
      await ledger.settle(second.id, { inputTokens: 1, outputTokens: 1 });
      await expect(ledger.reserve({ inputTokens: 1, outputTokens: 1,
        purpose: "turn", model: "owned-protocol-model" })).rejects.toBeInstanceOf(Error);
      expect((await ledger.usage()).admittedAttempts).toBe(2);
    } finally {
      jest.useRealTimers();
      owned.child.stdout.resume();
    }
  }, 15000);
}

linuxTest("an unknown mutation acknowledgement still closes every caller and forbids later admission", async () => {
  const owned = fixture(), ledger = client(owned);
  await ledger.usage();
  owned.child.stdout.pause();
  jest.useFakeTimers();
  try {
    const reservation = ledger.reserve({ inputTokens: 20, outputTokens: 20,
      purpose: "turn", model: "owned-protocol-model" })
      .then(value => ({ value }), (error: unknown) => ({ error }));
    const read = ledger.usage().then(value => ({ value }), (error: unknown) => ({ error }));
    jest.advanceTimersByTime(15000);
    const mutation = await reservation, observer = await read;
    if (!("error" in mutation) || !("error" in observer)) throw new Error("Unknown mutation remained usable");
    expect(mutation.error).toBeInstanceOf(Error);
    expect(observer.error).toBe(mutation.error);
    owned.child.stdout.resume();
    await expect(ledger.usage()).rejects.toBe(mutation.error);
    await expect(ledger.reserve({ inputTokens: 1, outputTokens: 1,
      purpose: "turn", model: "owned-protocol-model" })).rejects.toBe(mutation.error);
  } finally {
    jest.useRealTimers();
    owned.child.stdout.resume();
  }
}, 15000);

linuxTest("all 32 unresolved reads block admission without consuming the actual durable cap", async () => {
  const owned = fixture(), ledger = client(owned);
  await ledger.usage();
  owned.child.stdout.pause();
  jest.useFakeTimers();
  try {
    const reads = Array.from({ length: 32 }, () => ledger.usage()
      .then(() => { throw new Error("Paused read unexpectedly completed"); }, (error: unknown) => error));
    jest.advanceTimersByTime(15000);
    for (const error of await Promise.all(reads)) expect(error).toBeInstanceOf(Error);
    await expect(ledger.reserve({ inputTokens: 1, outputTokens: 1,
      purpose: "turn", model: "owned-protocol-model" })).rejects.toThrow("Too many pending usage admissions");
    const drained = new Promise<void>(resolve => {
      let lines = 0;
      const receive = (chunk: Buffer) => {
        for (const byte of chunk) if (byte === 10) lines++;
        if (lines === 32) { owned.child.stdout.off("data", receive); resolve(); }
      };
      owned.child.stdout.on("data", receive);
    });
    owned.child.stdout.resume();
    await drained;
    expect((await ledger.usage()).admittedAttempts).toBe(0);
    for (let i = 0; i < 2; i++) {
      const admitted = await ledger.reserve({ inputTokens: 1, outputTokens: 1,
        purpose: "turn", model: "owned-protocol-model" });
      await ledger.settle(admitted.id, { inputTokens: 1, outputTokens: 1 });
    }
    await expect(ledger.reserve({ inputTokens: 1, outputTokens: 1,
      purpose: "turn", model: "owned-protocol-model" })).rejects.toBeInstanceOf(Error);
    expect((await ledger.usage()).admittedAttempts).toBe(2);
  } finally {
    jest.useRealTimers();
    owned.child.stdout.resume();
  }
}, 15000);

for (const corruption of ["usage", "state", "snapshot", "run-identity", "generation", "duplicate"] as const) {
  test(`late ${corruption} protocol corruption remains terminal for independent callers`, async () => {
    const approved = grant("test-late-read");
    const snapshot = { schemaVersion: 1, source: "single-usage-authority-export", authorityId: newId("authority"),
      grant: { ...approved, runId: corruption === "run-identity" ? newId("run") : approved.runId },
      generation: corruption === "generation" ? 2 : 1, closed: false, attempts: [] };
    const value = corruption === "state" ? "invalid-state"
      : corruption === "run-identity" || corruption === "generation" ? snapshot : null;
    // A real child protocol peer emits corrupt/duplicate bytes, never a provider or durable authority fixture.
    const source = `let pending='',count=0;
      process.stdin.setEncoding('utf8');
      process.stdin.on('data',chunk=>{pending+=chunk;let end;
        while((end=pending.indexOf('\\n'))>=0){
          const request=JSON.parse(pending.slice(0,end));pending=pending.slice(end+1);count++;
          const response=JSON.stringify({id:request.id,ok:true,value:count===2?${JSON.stringify(value)}:{}});
          process.stdout.write(response+'\\n');
          if(count===2&&${corruption === "duplicate"})process.stdout.write(response+'\\n');
        }});
      process.stdin.on('end',()=>process.exit(0));`;
    const owned = fixture(source), ledger = client(owned);
    await ledger.usage();
    owned.child.stdout.pause();
    jest.useFakeTimers();
    try {
      const read = corruption === "usage" ? ledger.usage()
        : corruption === "state" || corruption === "duplicate" ? ledger.stateOf(newId("attempt"))
        : ledger.readRun(approved.runId, 1);
      const expired = read.then(() => { throw new Error("Paused read unexpectedly completed"); }, (error: unknown) => error);
      jest.advanceTimersByTime(15000);
      expect(await expired).toBeInstanceOf(Error);
      const observer = ledger.usage().then(value => ({ value }), (error: unknown) => ({ error }));
      owned.child.stdout.resume();
      const result = await observer;
      if (!("error" in result)) throw new Error("Late protocol corruption left the authority usable");
      expect(result.error).toBeInstanceOf(Error);
      await expect(ledger.reserve({ inputTokens: 1, outputTokens: 1,
        purpose: "turn", model: "owned-protocol-model" })).rejects.toBe(result.error);
    } finally {
      jest.useRealTimers();
      owned.child.stdout.resume();
    }
  }, 15000);
}
