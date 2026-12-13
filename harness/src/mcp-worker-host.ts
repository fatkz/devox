import { spawn } from "node:child_process";
import { isAbsolute } from "node:path";

/** Fixed entry executed INSIDE the isolated Linux worker. It launches one
 * host-admitted stdio executable, not code/config selected by MCP metadata.
 * MCP bytes stay raw; the native MCP manager implements the protocol. */
export interface MCPWorkerLaunchConfig {
  schemaVersion: 1;
  command: string;
  args: string[];
}
const encoded = process.argv[2];
if (!encoded || encoded.length > 1_048_576 || !/^[A-Za-z0-9_-]+$/.test(encoded)) throw new Error("Invalid MCP worker launch envelope");
const config: MCPWorkerLaunchConfig = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
if (!config || config.schemaVersion !== 1 || Object.keys(config).some(key => !["schemaVersion", "command", "args"].includes(key)) ||
  typeof config.command !== "string" || !isAbsolute(config.command) || config.command.includes("\0") ||
  !Array.isArray(config.args) || config.args.some(arg => typeof arg !== "string" || arg.includes("\0"))) throw new Error("Invalid MCP worker launch config");
// No shell, inherited descriptors, host env, extra IPC, credentials or provider
// helpers. process.env is the isolation backend's freshly constructed environment.
const child = spawn(config.command, config.args, { cwd: process.cwd(), env: process.env, stdio: ["pipe", "pipe", "pipe"] });
process.stdin.pipe(child.stdin);
child.stdout.pipe(process.stdout);
child.stderr.pipe(process.stderr);
let stopping = false;
const stop = (): void => {
  if (stopping) return;
  stopping = true;
  process.stdin.destroy();
  child.kill("SIGTERM");
};
child.once("error", () => { process.exitCode = 1; stop(); });
child.stdin.on("error", stop);
process.stdin.once("error", stop);
process.stdout.once("error", stop);
child.once("close", code => {
  process.exitCode = code ?? 1;
  process.stdin.unpipe(child.stdin);
  process.stdin.destroy();
  // Child stdio has drained at close; natural exit preserves the final frames.
});
process.once("SIGTERM", stop);
process.once("SIGINT", stop);
