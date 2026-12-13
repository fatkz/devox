// Cross-platform worker smoke test: spawns an isolated worker (macOS seatbelt or
// Linux bwrap), executes a real (realpath-resolved) binary inside it with the
// workspace mounted, and asserts the sandboxed process read a workspace file.
// Exits 0 on success, 1 on failure. Used by CI to verify the worker backend.
import { spawnIsolatedWorker } from "../src/worker-isolation.ts";
import { ROOT } from "../src/paths.ts";
import { mkdirSync, writeFileSync, realpathSync, rmSync } from "node:fs";
import { join } from "node:path";

const isLinux = process.platform === "linux";
// Must live under <ROOT>/harness/workspaces (the only operator-workspace location the
// worker isolation allows); anywhere else is rejected as harness-private data.
const ws = join(ROOT, "harness/workspaces", `smoke-${process.pid}`);
rmSync(ws, { recursive: true, force: true });
mkdirSync(ws, { recursive: true });
const wsReal = realpathSync(ws);
writeFileSync(join(wsReal, "hello.txt"), "worker-ran-inside-sandbox");

// The harness rejects symlinked executables (/bin -> /usr/bin on many distros), so resolve it.
const cat = realpathSync("/bin/cat");
// On Linux the workspace is mounted at guestWorkspace; on macOS it stays at its host path.
const fileArg = isLinux ? "/workspace/hello.txt" : join(wsReal, "hello.txt");
const worker = spawnIsolatedWorker({
  workspace: wsReal,
  ...(isLinux ? { guestWorkspace: "/workspace" } : {}),
  executable: cat,
  args: [fileArg],
  timeoutMs: 15000,
});

let out = "";
worker.process.stdout.on("data", (d: Buffer) => { out += d.toString(); });
worker.process.stderr.on("data", (d: Buffer) => { out += d.toString(); });
const code: number = await new Promise(resolve => worker.process.on("exit", (c: number | null) => resolve(c ?? -1)));
worker.dispose();
rmSync(ws, { recursive: true, force: true });

const ok = code === 0 && out.includes("worker-ran-inside-sandbox");
console.log(`worker-smoke: platform=${process.platform} isolation=${worker.isolation} exit=${code} output=${JSON.stringify(out.trim())} => ${ok ? "OK" : "FAIL"}`);
process.exit(ok ? 0 : 1);
