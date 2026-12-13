import { join } from "node:path";
import { finished } from "node:stream/promises";
import { directory, isolateProcess, ROOT, STATE } from "./paths";
import {
  HEADER_BYTES, INPUT_BYTES, parseRemoteLaunch, stableJson,
} from "./integration-runtime";
import { prepareRemoteWorker } from "./linux-integration-runtime";
import { readJsonHeader, WorkerJsonLines } from "./worker-transport";
import { spawnIsolatedWorker, type IsolatedWorker } from "./worker-isolation";

export async function serveRemoteWorker(): Promise<void> {
  if (process.platform !== "linux") {
    throw new Error("The managed worker host requires Linux namespaces");
  }
  isolateProcess();
  for (const key of Object.keys(process.env)) {
    if (key.startsWith("HARNESS_")) delete process.env[key];
  }
  process.chdir(directory(join(STATE, "worker-host")));

  const controller = new AbortController();
  const closed = Promise.withResolvers<void>();
  let worker: IsolatedWorker | undefined;
  let stopping = false;
  let failure: Error | undefined;
  let reapTimer: NodeJS.Timeout | undefined;

  const stop = (error?: Error): void => {
    if (error && !failure) failure = error;
    if (stopping) return;
    stopping = true;
    controller.abort(error ?? new Error("Remote channel closed"));
    worker?.dispose();
    reapTimer = setTimeout(() => {
      process.stderr.write("Remote worker cleanup was not confirmed\n");
      process.exit(1);
    }, 7000);
  };
  const terminated = (): void => stop();
  const streamFailure = (error: Error): void => stop(error);

  for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"] as const) {
    process.once(signal, terminated);
  }
  process.stdin.once("end", terminated);
  process.stdin.once("error", streamFailure);
  process.stdout.once("error", streamFailure);
  process.stderr.once("error", streamFailure);
  const startup = setTimeout(
    () => stop(new Error("Remote worker launch header timed out")),
    10_000,
  );

  try {
    const header = await readJsonHeader(process.stdin, HEADER_BYTES, controller.signal);
    clearTimeout(startup);
    const launch = parseRemoteLaunch(header.value, ROOT);
    const prepared = prepareRemoteWorker(launch);
    controller.signal.throwIfAborted();

    worker = spawnIsolatedWorker(prepared.options);
    worker.process.once("close", (code, signal) => {
      if (!stopping && (signal || code !== 0)) {
        failure ??= new Error(`Contained worker exited (${signal ?? code ?? "unknown"})`);
      }
      closed.resolve();
    });
    worker.process.once("error", streamFailure);
    if (worker.isolation !== "linux-bwrap") {
      throw new Error("Remote worker did not obtain Linux containment");
    }

    const input = new WorkerJsonLines(
      launch.maxMessageBytes,
      INPUT_BYTES,
      prepared.expectedLspServers
        ? message => {
          if (message.type !== "initialize" ||
              stableJson(message.servers) !== stableJson(prepared.expectedLspServers)) {
            throw new Error(
              "LSP initialization does not match current private Linux registration",
            );
          }
        }
        : undefined,
    );
    const output = new WorkerJsonLines(launch.maxMessageBytes, launch.maxOutputBytes);
    const outputComplete = finished(output);
    // Attach rejection handling immediately, before pipe setup or a first frame.
    const drained = outputComplete.catch(error => { streamFailure(error); });

    input.once("error", streamFailure);
    output.once("error", streamFailure);
    worker.process.stdin.once("error", streamFailure);
    worker.process.stdout.pipe(output).pipe(process.stdout, { end: false });
    worker.process.stderr.pipe(process.stderr, { end: false });
    input.pipe(worker.process.stdin);
    if (header.remainder.length) input.write(header.remainder);
    process.stdin.pipe(input);

    await closed.promise;
    await drained;
    process.stdin.unpipe(input);
    process.stdin.destroy();
    if (failure) throw failure;
  } finally {
    clearTimeout(startup);
    if (worker) {
      worker.dispose();
      const fatal = setTimeout(() => {
        process.stderr.write("Remote worker cleanup was not confirmed\n");
        process.exit(1);
      }, 7000);
      try {
        await closed.promise;
      } finally {
        clearTimeout(fatal);
      }
    }
    clearTimeout(reapTimer);
    process.stdin.destroy();
    for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"] as const) {
      process.off(signal, terminated);
    }
    process.stdin.off("end", terminated);
    process.stdin.off("error", streamFailure);
    process.stdout.off("error", streamFailure);
    process.stderr.off("error", streamFailure);
  }
}

if (import.meta.main) {
  try {
    await serveRemoteWorker();
  } catch (error) {
    process.exitCode = 1;
    process.stderr.write(
      `Remote worker rejected: ${error instanceof Error ? error.message : "invalid launch"}\n`,
    );
    process.stdin.destroy();
  }
}
