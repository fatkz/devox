import { connect } from "node:net";

/** Trusted native-MCP stdio relay only. No server command, config, credentials,
 * protocol implementation or execution authority lives in this subprocess. */
const [socketPath, token] = process.argv.slice(2);
if (!socketPath || !/^[a-f0-9]{64}$/.test(token ?? "")) throw new Error("Invalid contained MCP launcher arguments");
const socket = connect(socketPath);
let finished = false;
function stop(code: number, forced = true): void {
  if (finished) return;
  finished = true;
  process.exitCode = code;
  process.stdin.unpipe(socket);
  process.stdin.destroy();
  if (forced) { socket.destroy(); process.stdout.destroy(); }
}
socket.once("connect", () => {
  socket.write(`${JSON.stringify({ token })}\n`);
  process.stdin.pipe(socket);
  socket.pipe(process.stdout);
});
socket.once("error", () => stop(1));
socket.once("close", () => stop(0, false));
process.stdin.once("end", () => socket.end());
process.stdin.once("error", () => stop(1));
process.stdout.once("error", () => stop(1));
process.once("SIGTERM", () => stop(0));
process.once("SIGINT", () => stop(0));
