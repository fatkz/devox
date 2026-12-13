import { spawnIsolatedWorker, type IsolatedWorkerOptions } from "../../src/worker-isolation";

// Engineering fixture: actual containment/native IPC, not an SSH acceptance test.
const options = JSON.parse(process.argv[2] ?? "") as IsolatedWorkerOptions;
const mode = process.argv[3];
if (mode !== "normal" && mode !== "held") throw new Error("Unknown owned-worker fixture mode");

const worker = spawnIsolatedWorker(options);
const closed = Promise.withResolvers<{
  code: number | null;
  signal: NodeJS.Signals | null;
}>();
let stopping = false;
let failure: Error | undefined;

const stop = (): void => {
  if (stopping) return;
  stopping = true;
  worker.dispose();
};
const failed = (error: Error): void => {
  failure ??= error;
  stop();
};
process.once("SIGTERM", stop);
process.once("SIGHUP", stop);
process.stdin.once("end", stop);
process.stdin.once("error", failed);
process.stdout.once("error", failed);
worker.process.on("error", failed);
worker.process.stdin.on("error", failed);
worker.process.once("close", (code, signal) => closed.resolve({ code, signal }));

worker.process.stdout.pipe(process.stdout, { end: false });
worker.process.stderr.pipe(process.stderr, { end: false });
process.stdin.pipe(worker.process.stdin);

const status = await closed.promise;
process.stdin.unpipe(worker.process.stdin);
process.stdin.destroy();
process.off("SIGTERM", stop);
process.off("SIGHUP", stop);
process.stdin.off("end", stop);
process.stdin.off("error", failed);
process.stdout.off("error", failed);

if (failure) throw failure;
if (!stopping && (status.code !== 0 || status.signal !== null)) {
  throw new Error("Owned worker exited before fixture shutdown");
}
process.stderr.write(`OWNED_WORKER_REAPED ${JSON.stringify(status)}\n`);

if (mode === "held") {
  // The actual worker is already closed. Deliberately withhold the owner's
  // successful exit, then exit zero on forced SIGTERM. Forced zero must not
  // be mistaken for an owner acknowledgement.
  await new Promise<void>(resolve => {
    const timer = setInterval(() => process.stderr.write("OWNED_OWNER_WAITING\n"), 1000);
    process.once("SIGTERM", () => {
      clearInterval(timer);
      resolve();
    });
  });
}
