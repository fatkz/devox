import { afterEach, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AgentToolResult, AgentToolUpdateCallback } from "@oh-my-pi/pi-agent-core";
import { createWorkspaceTools, type WorkspaceTools, type WorkspaceToolsOptions } from "../src/workspace-tools";
import { spawnIsolatedWorker, type IsolatedWorkerOptions } from "../src/worker-isolation";
import { ROOT } from "../src/paths";

const directories: string[] = [];
const adapters: WorkspaceTools[] = [];
const servers: Server[] = [];
afterEach(async () => {
  for (const adapter of adapters.splice(0)) await adapter.close();
  for (const server of servers.splice(0)) server.close();
  for (const path of directories.splice(0)) rmSync(path, { recursive: true, force: true });
});
function directory(): string {
  const path = mkdtempSync(join(realpathSync(process.platform === "linux" ? "/var/tmp" : tmpdir()), "workspace-tools-test-"));
  directories.push(path);
  return path;
}
async function fixture(options: Partial<WorkspaceToolsOptions> = {}) {
  const workspace = directory();
  const adapter = await createWorkspaceTools({ workspace, ...options });
  adapters.push(adapter);
  return { workspace, adapter };
}
function invoke(adapter: WorkspaceTools, name: string, params: Record<string, unknown>, signal?: AbortSignal, update?: AgentToolUpdateCallback) {
  const tool = adapter.tools.find(tool => tool.name === name);
  if (!tool) throw new Error(`Missing tool ${name}`);
  return tool.execute(randomUUID(), params, signal, update, undefined as never);
}
function text(result: AgentToolResult): string {
  return result.content.filter(part => part.type === "text").map(part => part.text).join("\n");
}
function quote(value: string): string { return `'${value.replaceAll("'", "'\\''")}'`; }
const nativeTest = process.platform === "linux" ? test : test.skip;

test("macOS default rejects rather than falling back to local arbitrary execution", async () => {
  if (process.platform !== "darwin") return;
  await expect(createWorkspaceTools({ workspace: directory() })).rejects.toThrow("admitted Linux worker backend");
});

nativeTest("native read snapshots survive IPC and authorize an actual hashline edit", async () => {
  const { workspace, adapter } = await fixture();
  writeFileSync(join(workspace, "notes.txt"), "alpha\nbeta\n");
  const read = await invoke(adapter, "read", { path: "notes.txt:1-2" });
  const header = text(read).match(/\[notes\.txt#([0-9A-Fa-f]{4})\]/);
  expect(header).not.toBeNull();
  expect(text(read)).toContain("alpha");
  await invoke(adapter, "edit", { input: `*** Begin Patch\n[notes.txt#${header![1]}]\nPUT 1.=1:\n+changed\n*** End Patch\n` });
  expect(readFileSync(join(workspace, "notes.txt"), "utf8")).toBe("changed\nbeta\n");
  const stale = await invoke(adapter, "edit", { input: "*** Begin Patch\n[notes.txt#0000]\nPUT 1.=1:\n+stale\n*** End Patch\n" });
  expect(stale.isError).toBe(true);
  expect(readFileSync(join(workspace, "notes.txt"), "utf8")).toBe("changed\nbeta\n");
  await invoke(adapter, "write", { path: "created.txt", content: "inside-only\n" });
  expect(readFileSync(join(workspace, "created.txt"), "utf8")).toBe("inside-only\n");
  expect(text(await invoke(adapter, "glob", { path: "*.txt" }))).toContain("created.txt");
  expect(text(await invoke(adapter, "grep", { path: ".", pattern: "inside-only" }))).toContain("created.txt");
}, 60_000);


nativeTest("real OS scope denies protected reads, traversal, symlink escapes and mutations", async () => {
  const { workspace, adapter } = await fixture();
  const sibling = directory();
  const forbidden = join(sibling, "protected.txt");
  const secret = `private-${randomUUID()}`;
  writeFileSync(forbidden, secret);
  symlinkSync(forbidden, join(workspace, "escape"));
  const paths = [forbidden, join(workspace, "escape"), join(ROOT, "harness/package.json"), join(ROOT, "deliverables/vuln_knowledge_base.db"), `local://${forbidden}`];
  for (const path of paths) {
    const outcome = await invoke(adapter, "read", { path }).then(result => ({ result }), error => ({ error }));
    if ("result" in outcome) expect(text(outcome.result!)).not.toContain(secret);
    expect("error" in outcome || ("result" in outcome && outcome.result!.isError === true)).toBe(true);
  }
  const deniedWrite = await invoke(adapter, "write", { path: forbidden, content: "overwritten" }).then(result => ({ result }), error => ({ error }));
  expect("error" in deniedWrite || ("result" in deniedWrite && deniedWrite.result.isError === true)).toBe(true);
  expect(readFileSync(forbidden, "utf8")).toBe(secret);
  const source = `const fs=require('node:fs');let denied=0;for(const p of ${JSON.stringify([forbidden, join(ROOT, "harness/package.json")])}){try{fs.readFileSync(p)}catch{denied++}};try{fs.writeFileSync(${JSON.stringify(forbidden)},'escape')}catch{denied++};console.log(JSON.stringify({denied,leaks:Object.keys(process.env).filter(k=>k.startsWith('HARNESS_')||k==='SSH_AUTH_SOCK'),cwd:process.cwd()}))`;
  const result = await invoke(adapter, "bash", { command: `${quote(realpathSync(process.execPath))} --no-env-file --config=/dev/null -e ${quote(source)}`, timeout: 10 });
  expect(text(result)).toContain('"denied":3');
  expect(text(result)).toContain('"leaks":[]');
  expect(text(result)).toContain(workspace);
  expect(readFileSync(forbidden, "utf8")).toBe(secret);
}, 60_000);

nativeTest("network denial is physical, not an allowlist emulated by workspace tools", async () => {
  let hits = 0;
  const server = createServer((_request, response) => { hits++; response.end("host-secret"); });
  servers.push(server);
  const listening = Promise.withResolvers<void>();
  server.once("error", listening.reject); server.listen(0, "127.0.0.1", listening.resolve);
  await listening.promise;
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Missing listener address");
  const { adapter } = await fixture();
  const source = `fetch('http://127.0.0.1:${address.port}',{signal:AbortSignal.timeout(1500)}).then(()=>console.log('network-allowed')).catch(()=>console.log('network-denied'))`;
  const result = await invoke(adapter, "bash", { command: `${quote(realpathSync(process.execPath))} --no-env-file --config=/dev/null -e ${quote(source)}`, timeout: 5 });
  expect(text(result)).toContain("network-denied");
  expect(text(result)).not.toContain("network-allowed");
  expect(hits).toBe(0);
}, 60_000);

nativeTest("native errors and incremental progress cross IPC, then cancellation closes the entire adapter", async () => {
  const { workspace, adapter } = await fixture();
  await expect(invoke(adapter, "read", { path: "missing-file.txt" })).rejects.toThrow();
  const controller = new AbortController();
  const progress = Promise.withResolvers<void>();
  const command = `${quote(realpathSync(process.execPath))} --no-env-file --config=/dev/null -e ${quote("console.log('native-progress');setTimeout(()=>require('node:fs').writeFileSync('survived-abort.txt','leaked'),3000);setInterval(()=>{},1000)")}`;
  const running = invoke(adapter, "bash", { command, timeout: 30 }, controller.signal, update => {
    if (text(update).includes("native-progress")) progress.resolve();
  });
  const outcome = running.then(result => ({ result }), error => ({ error }));
  await progress.promise;
  controller.abort();
  expect("error" in await outcome).toBe(true);
  await expect(invoke(adapter, "read", { path: "." })).rejects.toThrow("cancelled");
  await adapter.close();
  // Real child-process timer: fake timers cannot prove that the OS reaped a
  // descendant before its independently scheduled filesystem side effect.
  await Bun.sleep(3100);
  expect(existsSync(join(workspace, "survived-abort.txt"))).toBe(false);
}, 60_000);

// These are real sandboxed protocol peers, not proof of native tool execution.
// They exercise fail-closed transport handling independently of the live SDK
// behavior above, without adding a test-only switch to the production worker.
function protocolPeer(source: string) {
  return (options: IsolatedWorkerOptions) => spawnIsolatedWorker({ ...options, args: ["--no-env-file", "--config=/dev/null", "-e", source] });
}

nativeTest("cancelled IPC errors retain the original error and await owner confirmation", async () => {
  const hello = JSON.stringify({
    type: "ready", protocol: 4,
    names: ["read", "glob", "grep", "edit", "write", "bash"],
  });
  const peer = protocolPeer(`
    const send = value => console.log(JSON.stringify(value));
    console.log(${JSON.stringify(hello)});
    let buffer = '', running;
    process.stdin.on('data', chunk => {
      buffer += chunk.toString();
      let end;
      while ((end = buffer.indexOf('\\n')) >= 0) {
        const request = JSON.parse(buffer.slice(0, end));
        buffer = buffer.slice(end + 1);
        if (request.type === 'initialize') {
          send({type:'ack',id:request.id,result:{operation:'initialize'}});
        } else if (request.type === 'user-bash') {
          running = request.id;
          send({type:'user-chunk',id:running,language:'bash',chunk:'WAITING'});
        } else if (request.type === 'cancel' && request.id === running) {
          send({type:'error',id:running,name:'OwnedQueueFailure',
            message:'original cancellation IPC error',code:'EQUEUED_CANCEL'});
        } else {
          throw new Error('Unexpected cancellation-peer request');
        }
      }
    });
  `);

  for (const reapFailure of [undefined, new Error("Owned finalization refused")]) {
    const closed = Promise.withResolvers<void>();
    const receipt = Promise.withResolvers<void>();
    const ready = Promise.withResolvers<void>();
    const expired = Promise.withResolvers<never>();
    void receipt.promise.catch(() => {});
    void expired.promise.catch(() => {});
    const deadline = setTimeout(
      () => expired.reject(new Error("Cancellation IPC regression timed out")),
      10000,
    );
    const controller = new AbortController();
    let holdReceipt = false;
    let receiptRejected = false;
    let adapter: WorkspaceTools | undefined;
    let execution: Promise<unknown> | undefined;
    try {
      adapter = await createWorkspaceTools({
        workspace: directory(), startupTimeoutMs: 5000,
        spawnWorker: options => {
          const worker = peer(options);
          worker.process.once("close", closed.resolve);
          return {
            ...worker,
            reaped: closed.promise.then(async () => {
              if (holdReceipt) await receipt.promise;
            }),
          };
        },
      });
      const outcome = adapter.executeBash("unused-by-protocol-peer", {
        signal: controller.signal,
        onChunk: chunk => { if (chunk.includes("WAITING")) ready.resolve(); },
      }).then(result => ({ result }), (error: unknown) => ({ error }));
      execution = outcome;
      let settled = false;
      void outcome.then(value => {
        settled = true;
        ready.reject("error" in value
          ? value.error : new Error("Peer completed instead of waiting"));
      });
      await Promise.race([ready.promise, expired.promise]);
      holdReceipt = true;
      controller.abort();

      const first = await Promise.race([
        closed.promise.then(() => "closed"),
        outcome.then(() => "settled"),
        expired.promise,
      ]);
      expect(first).toBe("closed");
      expect(settled).toBe(false);
      expect(adapter.retiredByCancellation).toBe(true);

      if (reapFailure) {
        receiptRejected = true;
        receipt.reject(reapFailure);
      } else receipt.resolve();

      const value = await Promise.race([outcome, expired.promise]);
      if (!("error" in value)) throw new Error("IPC error became cancellation success");
      let original = value.error;
      if (reapFailure) {
        expect(value.error).toBeInstanceOf(AggregateError);
        const aggregate = value.error as AggregateError;
        expect(aggregate.errors[1]).toBe(reapFailure);
        original = aggregate.errors[0];
      }
      expect(original).toMatchObject({
        name: "OwnedQueueFailure",
        message: "original cancellation IPC error",
        code: "EQUEUED_CANCEL",
      });
      await expect(adapter.executeBash("must-not-be-dispatched"))
        .rejects.toBe(original);
    } finally {
      clearTimeout(deadline);
      receipt.resolve();
      controller.abort();
      try {
        if (adapter) {
          if (receiptRejected) {
            const error = await adapter.close().then(
              () => undefined, (error: unknown) => error,
            );
            expect(error).toBeInstanceOf(AggregateError);
            expect((error as AggregateError).errors).toEqual([reapFailure]);
          } else await adapter.close();
        }
      } finally { await execution; }
    }
  }
}, 30000);

nativeTest("malformed, oversized and crashed sandbox peers reject factory startup", async () => {
  for (const source of ["console.log('not-json')", "console.log('x'.repeat(2048))", "process.exit(9)"]) {
    await expect(createWorkspaceTools({ workspace: directory(), maxMessageBytes: 1024, startupTimeoutMs: 5000,
      spawnWorker: protocolPeer(source) })).rejects.toThrow();
  }
}, 30_000);

nativeTest("worker crash rejects every outstanding call and close remains idempotent", async () => {
  const hello = JSON.stringify({ type: "ready", protocol: 4, names: ["read", "glob", "grep", "edit", "write", "bash"] });
  const { adapter } = await fixture({ spawnWorker: protocolPeer(`console.log(${JSON.stringify(hello)});let buffer='';process.stdin.on('data',data=>{buffer+=data.toString();let end;while((end=buffer.indexOf('\\n'))>=0){const request=JSON.parse(buffer.slice(0,end));buffer=buffer.slice(end+1);if(request.type==='initialize')console.log(JSON.stringify({type:'ack',id:request.id,result:{operation:'initialize'}}));else process.exit(17);}})`) });
  await expect(invoke(adapter, "read", { path: "." })).rejects.toThrow("exited");
  await adapter.close();
  await adapter.close();
}, 30_000);

nativeTest("request bounds reject oversized input before dispatch", async () => {
  const { adapter } = await fixture({ maxMessageBytes: 1024 });
  await expect(invoke(adapter, "write", { path: "large.txt", content: "x".repeat(2048) })).rejects.toThrow("message bound");
  expect(text(await invoke(adapter, "bash", { command: "pwd" }))).toContain("workspace-tools-test-");
}, 60_000);

nativeTest("host user-bash returns the native nonzero status and lossless output counts", async () => {
  const { adapter } = await fixture();
  const expected = "native-user-shell\n";
  const result = await adapter.executeBash(`/bin/sh -c ${quote("printf 'native-user-shell\\n'; exit 7")}`);
  expect(result.exitCode).toBe(7);
  expect(result.cancelled).toBe(false);
  expect(result.truncated).toBe(false);
  expect(result.output).toContain(expected.trim());
  expect(result.totalBytes).toBe(Buffer.byteLength(expected));
}, 60_000);

nativeTest("host user-bash cancellation preserves the native result and reaps descendants", async () => {
  // This integration case observes a separate native subprocess clock and its
  // stdout pipe; advancing this test process's fake timers cannot drive either.
  const { workspace, adapter } = await fixture();
  const controller = new AbortController();
  const source = "console.log('before-user-cancel');const fs=require('node:fs');fs.writeFileSync('user-bash-started','yes');setTimeout(()=>fs.writeFileSync('survived-user-abort','bad'),3000);setInterval(()=>{},1000)";
  const running = adapter.executeBash(`${quote(realpathSync(process.execPath))} --no-env-file --config=/dev/null -e ${quote(source)}`,
    { signal: controller.signal });
  const outcome = running.then(result => ({ result }), error => ({ error }));
  const started = join(workspace, "user-bash-started");
  const deadline = Date.now() + 10_000;
  while (!existsSync(started) && Date.now() < deadline) await Bun.sleep(20);
  expect(existsSync(started)).toBe(true);
  await Bun.sleep(100);
  controller.abort();
  const settled = await outcome;
  if (!("result" in settled)) throw settled.error;
  expect(settled.result.cancelled).toBe(true);
  expect(settled.result.exitCode).toBeUndefined();
  expect(settled.result.output).toContain("before-user-cancel");
  await adapter.close();
  await Bun.sleep(3100);
  expect(existsSync(join(workspace, "survived-user-abort"))).toBe(false);
}, 60_000);

nativeTest("host user-bash timeout preserves the native cancellation and timeout flags", async () => {
  // Exercise pi-natives' actual deadline, which does not use the JS fake clock.
  const { adapter } = await fixture();
  const result = await adapter.executeBash("/bin/sleep 30", { timeoutMs: 100 });
  expect(result.cancelled).toBe(true);
  expect(result.timedOut).toBe(true);
  expect(result.exitCode).toBeUndefined();
  await adapter.close();
}, 60_000);

nativeTest("host user-bash rejects malformed native-result payloads rather than guessing status", async () => {
  const hello = JSON.stringify({ type: "ready", protocol: 4, names: ["read", "glob", "grep", "edit", "write", "bash"] });
  const source = `console.log(${JSON.stringify(hello)});let buffer='';process.stdin.on('data',data=>{buffer+=data.toString();let end;while((end=buffer.indexOf('\\n'))>=0){const request=JSON.parse(buffer.slice(0,end));buffer=buffer.slice(end+1);if(request.type==='initialize')console.log(JSON.stringify({type:'ack',id:request.id,result:{operation:'initialize'}}));else console.log(JSON.stringify({type:'bash-result',id:request.id,result:{output:'fake',exitCode:0,cancelled:false,truncated:false}}));}})`;
  const { adapter } = await fixture({ spawnWorker: protocolPeer(source) });
  await expect(adapter.executeBash("pwd")).rejects.toThrow("Malformed workspace worker response");
}, 30_000);
