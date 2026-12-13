import { afterEach, expect, test } from "bun:test";
import { createHash, randomUUID } from "node:crypto";
import {
  existsSync,
  linkSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  watch,
  writeFileSync,
} from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { quotePosixArgv } from "@oh-my-pi/pi-coding-agent/utils/shell-quote";
import {
  createWorkspaceTools,
  createWorkspaceUserExecutionHost,
  type WorkspaceTools,
} from "../src/workspace-tools";

const adapters: WorkspaceTools[] = [];
const directories: string[] = [];
const listeners: Server[] = [];
const nativeTest = process.platform === "linux" ? test : test.skip;

afterEach(async () => {
  const failures: unknown[] = [];
  for (const adapter of adapters.splice(0)) try { await adapter.close(); } catch (error) { failures.push(error); }
  for (const listener of listeners.splice(0)) try {
    const stopped = Promise.withResolvers<void>();
    listener.close(error => error ? stopped.reject(error) : stopped.resolve());
    await stopped.promise;
  } catch (error) { failures.push(error); }
  for (const directory of directories.splice(0)) try { rmSync(directory, { recursive: true, force: true }); } catch (error) { failures.push(error); }
  if (failures.length) throw new AggregateError(failures, "Contained Python/source fixture cleanup failed");
});

function directory(): string {
  const value = mkdtempSync(
    join(realpathSync(process.platform === "linux" ? "/var/tmp" : tmpdir()), "workspace-python-source-"),
  );
  directories.push(value);
  return value;
}

async function fixture(readOnly = false) {
  const workspace = directory();
  const adapter = await createWorkspaceTools({
    workspace,
    workspaceAccess: readOnly ? "read-only" : "read-write",
  });
  adapters.push(adapter);
  return { workspace, adapter };
}

nativeTest("Python uses a retained native kernel and resets across actual chat identities", async () => {
  const { workspace, adapter } = await fixture();
  const execution = createWorkspaceUserExecutionHost(adapter);
  const firstChat = randomUUID();
  const secondChat = randomUUID();
  const signal = new AbortController().signal;
  const context = {
    cwd: workspace,
    sessionId: firstChat,
    excludeFromContext: false,
    signal,
  };

  const first = await execution.python(
    "import os\nretained = [1]\nprint(os.getpid())",
    context,
  );
  expect(first.exitCode).toBe(0);
  const pid = first.output.trim();

  const second = await execution.python(
    "retained.append(2)\nprint(os.getpid())\nprint(retained)",
    context,
  );
  expect(second.exitCode).toBe(0);
  expect(second.output).toContain(pid);
  expect(second.output).toContain("[1, 2]");

  const failure = await execution.python(
    "raise ValueError('native-python-error')",
    context,
  );
  expect(failure.exitCode).toBe(1);
  expect(failure.output).toContain("native-python-error");

  const preserved = await execution.python("print(retained)", context);
  expect(preserved.output).toContain("[1, 2]");

  const changed = await execution.python(
    "print('retained' in globals())",
    { ...context, sessionId: secondChat },
  );
  expect(changed.exitCode).toBe(0);
  expect(changed.output.trim()).toBe("False");

  const returned = await execution.python(
    "print('retained' in globals())",
    context,
  );
  expect(returned.output.trim()).toBe("False");

  await adapter.executePython("reset_me = 7", { sessionId: firstChat });
  const reset = await adapter.executePython(
    "print('reset_me' in globals())",
    { sessionId: firstChat, reset: true },
  );
  expect(reset.output.trim()).toBe("False");
}, 60_000);

nativeTest("Python returns native output counts and source returns exact binary bytes", async () => {
  const { workspace, adapter } = await fixture();
  const chunks: string[] = [];
  const result = await adapter.executePython(
    "print('native-bytes')",
    { sessionId: randomUUID(), onChunk: chunk => chunks.push(chunk) },
  );
  expect(result.exitCode).toBe(0);
  expect(result.cancelled).toBe(false);
  expect(result.totalBytes).toBe(Buffer.byteLength("native-bytes\n"));
  expect(result.stdinRequested).toBe(false);
  expect(chunks.join("")).toContain("native-bytes");

  const expected = Buffer.from([0, 255, 1, 10, 128, 42]);
  writeFileSync(join(workspace, "selected.bin"), expected);
  const source = await adapter.source({
    operation: "read",
    path: "selected.bin",
    maxBytes: expected.length,
  });
  if (source.kind !== "file") throw new Error("Expected file source");
  expect(Buffer.from(source.data, "base64")).toEqual(expected);
  expect(source.bytes).toBe(expected.length);
  expect(source.sha256).toBe(
    createHash("sha256").update(expected).digest("hex"),
  );
  await expect(adapter.source({
    operation: "read",
    path: "selected.bin",
    maxBytes: expected.length - 1,
  })).rejects.toThrow("byte bound");
}, 60_000);

nativeTest("RO kernel execution cannot mutate its workspace or read a protected sibling", async () => {
  const { workspace, adapter } = await fixture(true);
  writeFileSync(join(workspace, "owned.txt"), "original");
  const outside = directory();
  const protectedFile = join(outside, "protected.txt");
  const secret = `private-${randomUUID()}`;
  writeFileSync(protectedFile, secret);

  const deniedWrite = await adapter.executePython(
    "from pathlib import Path\nPath('owned.txt').write_text('changed')",
    { sessionId: randomUUID() },
  );
  expect(deniedWrite.exitCode).toBe(1);
  expect(readFileSync(join(workspace, "owned.txt"), "utf8")).toBe("original");

  const deniedRead = await adapter.executePython(
    `from pathlib import Path\nprint(Path(${JSON.stringify(protectedFile)}).read_text())`,
    { sessionId: randomUUID() },
  );
  expect(deniedRead.exitCode).toBe(1);
  expect(deniedRead.output).not.toContain(secret);
}, 60_000);

nativeTest("Python network denial is physical and does not use a host Python backend", async () => {
  let hits = 0;
  const server = createServer((_request, response) => {
    hits++;
    response.end("host-only");
  });
  listeners.push(server);
  const listening = Promise.withResolvers<void>();
  server.once("error", listening.reject);
  server.listen(0, "127.0.0.1", listening.resolve);
  await listening.promise;
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("No server address");

  const { adapter } = await fixture();
  const result = await adapter.executePython(
    [
      "import socket",
      "try:",
      `    connection = socket.create_connection(('127.0.0.1', ${address.port}), timeout=1)`,
      "    connection.close()",
      "    print('NETWORK_ALLOWED')",
      "except OSError:",
      "    print('NETWORK_DENIED')",
    ].join("\n"),
    { sessionId: randomUUID() },
  );
  expect(result.exitCode).toBe(0);
  expect(result.output).toContain("NETWORK_DENIED");
  expect(result.output).not.toContain("NETWORK_ALLOWED");
  expect(hits).toBe(0);
}, 60_000);

function watchOwnedFile(path: string) {
  const completion = Promise.withResolvers<void>();
  const watcher = watch(dirname(path), () => {
    if (existsSync(path)) completion.resolve();
  });
  const timeout = setTimeout(
    () => completion.reject(new Error(`Owned process readiness missing: ${path}`)),
    15_000,
  );
  const close = () => { clearTimeout(timeout); watcher.close(); };
  watcher.once("error", completion.reject);
  if (existsSync(path)) completion.resolve();
  return { ready: completion.promise.finally(close), reject: completion.reject, close };
}

function expectFileLock(path: string, held: boolean): void {
  const probe = spawnSync("/usr/bin/flock", [
    "--exclusive", "--nonblock", "--conflict-exit-code", "73", "--", path, "/bin/true",
  ], { encoding: "utf8", timeout: 5000 });
  if (probe.error) throw probe.error;
  expect(probe.status).toBe(held ? 73 : 0);
}

nativeTest("Python cancellation reaps its descendants without terminating independent workspace execution", async () => {
  const { workspace, adapter } = await fixture();
  const sessionId = randomUUID();
  await adapter.adoptSession(sessionId);
  const controller = new AbortController();
  const siblingController = new AbortController();
  const bun = realpathSync(process.execPath);
  const argv = (source: string) => [bun, "--no-env-file", "--no-install", "--config=/dev/null", "-e", source];
  const heldChild = (stem: string, exitCode: number) => [
    "const fs=require('node:fs');const path=require('node:path');",
    // The outer POSIX flock owns the inherited descriptor; no socket lock.
    `const release=path.resolve(${JSON.stringify(`${stem}.release`)});`,
    `const watcher=fs.watch('.',()=>{if(fs.existsSync(release)){watcher.close();process.exit(${exitCode});}});`,
    `fs.writeFileSync(${JSON.stringify(`${stem}.owned`)},'owned');`,
    `console.log(${JSON.stringify(`${stem}_READY`)});`,
  ].join("");
  const lockedArgv = (stem: string, exitCode: number) => [
    "/usr/bin/flock", "--exclusive", "--nonblock", "--no-fork", "--", `${stem}.lock`,
    ...argv(heldChild(stem, exitCode)),
  ];
  const code = [
    "import subprocess",
    `child = subprocess.Popen(${JSON.stringify(lockedArgv("python-child", 0))}, stderr=subprocess.STDOUT)`,
    "status = child.wait()",
    "if status != 0:",
    "    raise RuntimeError(f'Owned child exited before cancellation: {status}')",
  ].join("\n");

  // Install both observers before either process can publish its owned file.
  const ready = watchOwnedFile(join(workspace, "python-child.owned"));
  const siblingReady = watchOwnedFile(join(workspace, "workspace-sibling.owned"));
  const sibling = adapter.executeBash(quotePosixArgv(lockedArgv("workspace-sibling", 7)), {
    sessionId,
    signal: siblingController.signal,
  });
  const running = adapter.executePython(code, { sessionId, signal: controller.signal });
  const outcome = running.then(result => ({ result }), (error: unknown) => ({ error }));
  const siblingOutcome = sibling.then(result => ({ result }), (error: unknown) => ({ error }));
  void outcome.then(value => ready.reject("error" in value ? value.error : new Error(
    `Python cell ended before owned child readiness (exit ${value.result.exitCode}): ${value.result.output.slice(-4096)}`,
  )));
  void siblingOutcome.then(value => siblingReady.reject("error" in value ? value.error : new Error(
    `Workspace process ended before readiness (exit ${value.result.exitCode}): ${value.result.output.slice(-4096)}`,
  )));

  try {
    await Promise.all([ready.ready, siblingReady.ready]);
    for (const stem of ["python-child", "workspace-sibling"]) {
      expect(readFileSync(join(workspace, `${stem}.owned`), "utf8")).toBe("owned");
      expectFileLock(join(workspace, `${stem}.lock`), true);
    }

    controller.abort();
    const settled = await outcome;
    if (!("result" in settled)) throw settled.error;
    expect(settled.result.cancelled).toBe(true);
    expect(settled.result.exitCode).toBeUndefined();

    expectFileLock(join(workspace, "python-child.lock"), false);
    expectFileLock(join(workspace, "workspace-sibling.lock"), true);

    writeFileSync(join(workspace, "workspace-sibling.release"), "finish");
    const siblingSettled = await siblingOutcome;
    if (!("result" in siblingSettled)) throw siblingSettled.error;
    expect(siblingSettled.result.exitCode).toBe(7);
    expect(siblingSettled.result.cancelled).toBe(false);
    const workspaceLive = await adapter.executeBash("printf workspace-still-live", { sessionId });
    expect(workspaceLive.exitCode).toBe(0);
    expect(workspaceLive.output).toBe("workspace-still-live");

    const recreated = await adapter.executePython("print('child' in globals())", { sessionId });
    expect(recreated.exitCode).toBe(0);
    expect(recreated.output.trim()).toBe("False");
  } finally {
    ready.close();
    siblingReady.close();
    controller.abort();
    siblingController.abort();
    await Promise.all([outcome, siblingOutcome]);
  }
}, 60_000);

nativeTest("source rejects credentials, hard links and symlink escapes", async () => {
  const { workspace, adapter } = await fixture(true);
  const outside = directory();
  const protectedFile = join(outside, "outside.txt");
  writeFileSync(protectedFile, "outside");
  writeFileSync(join(workspace, ".env"), "TOKEN=not-a-source");
  symlinkSync(protectedFile, join(workspace, "escape"));
  linkSync(protectedFile, join(workspace, "hardlink"));

  for (const path of [
    ".env",
    "escape",
    "hardlink",
    "../outside.txt",
    protectedFile,
  ]) {
    await expect(adapter.source({
      operation: "read",
      path,
      maxBytes: 1024,
    })).rejects.toThrow();
  }
}, 60_000);

