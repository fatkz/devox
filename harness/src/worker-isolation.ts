import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { closeSync, constants, existsSync, lstatSync, mkdirSync, mkdtempSync, openSync, realpathSync, rmdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { Duplex } from "node:stream";
import { dlopen, toArrayBuffer } from "bun:ffi";
import { ROOT } from "./paths";

export type WorkspaceAccess = "read-only" | "read-write";
export interface IsolatedWorkerOptions {
  workspace: string;
  workspaceAccess?: WorkspaceAccess;
  /** Linux mount destination/logical cwd; workspace remains the physical host source. */
  guestWorkspace?: string;
  executable: string;
  args: readonly string[];
  readOnlyPaths?: readonly string[];
  env?: Readonly<Record<string, string>>;
  timeoutMs?: number;
  signal?: AbortSignal;
  maxOutputBytes?: number;
}
export type WorkerIsolation = "linux-bwrap" | "darwin-seatbelt";
export interface IsolatedWorker {
  process: ChildProcessWithoutNullStreams;
  isolation: WorkerIsolation;
  dispose(): void;
  /**
   * Optional backend confirmation after raw process close. Rejects when the
   * trusted execution owner did not confirm successful finalization.
   * Producers handle rejection immediately; consumers may await it later.
   */
  readonly reaped?: Promise<void>;
}
export interface IsolatedWorkerResult {
  exitCode: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  truncated: boolean;
  isolation: WorkerIsolation;
}

const workspaces = join(ROOT, "harness/workspaces");
const dependencies = join(ROOT, "harness/node_modules");
const bootstrap = join(ROOT, "harness/src");
const safeEnvironment: Readonly<Record<string, true>> = { LANG: true, LC_ALL: true, LC_CTYPE: true, TERM: true, TZ: true, NO_COLOR: true, FORCE_COLOR: true };
const linuxSystemPaths = ["/usr", "/bin", "/sbin", "/lib", "/lib64"];
const darwinSystemPaths = ["/usr", "/System", "/Library/Apple", "/bin", "/sbin", "/private/etc", "/private/var/db"];

function within(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel === "" || rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}
function overlap(a: string, b: string): boolean { return within(a, b) || within(b, a); }
function canonicalPath(value: string, label: string): string {
  if (typeof value !== "string" || !isAbsolute(value) || /[\x00-\x1f\x7f]/.test(value)) throw new Error(`Invalid ${label} path`);
  const path = resolve(value);
  if (realpathSync(path) !== path) throw new Error(`Symlinked ${label} paths are not permitted`);
  const stat = lstatSync(path);
  if (!stat.isDirectory() && !stat.isFile()) throw new Error(`${label} must be a regular file or directory`);
  return path;
}
function positiveLimit(value: number | undefined, fallback: number, label: string): number {
  const result = value ?? fallback;
  if (!Number.isSafeInteger(result) || result <= 0) throw new Error(`${label} must be a positive safe integer`);
  return result;
}
function systemContains(path: string): boolean {
  const roots = process.platform === "darwin" ? darwinSystemPaths : linuxSystemPaths;
  return roots.some(root => existsSync(root) && within(realpathSync(root), path));
}
function validate(options: IsolatedWorkerOptions) {
  const workspace = canonicalPath(options.workspace, "workspace");
  const workspaceAccess = options.workspaceAccess === undefined ? "read-write" : options.workspaceAccess;
  if (workspaceAccess !== "read-only" && workspaceAccess !== "read-write") throw new Error("Invalid workspace access grant");
  if (!lstatSync(workspace).isDirectory()) throw new Error("Workspace must be a directory");
  if (within(workspace, ROOT) || within(ROOT, workspace) && !within(workspaces, workspace)) {
    throw new Error("Workspace must be separate from harness private data");
  }
  if (systemContains(ROOT)) throw new Error("Harness private data cannot reside inside sandbox system runtime roots");
  if (["/tmp", "/private/tmp", realpathSync(tmpdir())].includes(workspace)) {
    throw new Error("Workspace cannot expose a whole host temporary directory");
  }
  // A writable system directory would defeat both the runtime mount and executable boundary.
  if ([...linuxSystemPaths, ...darwinSystemPaths, "/dev", "/proc", "/etc", "/home", "/Users", "/private"].some(root => within(workspace, root) || within(root, workspace) && !["/home", "/Users", "/private"].includes(root))) {
    throw new Error("Workspace overlaps a protected system root");
  }
  const readOnlyPaths = [...new Set((options.readOnlyPaths ?? []).map(path => canonicalPath(path, "read-only runtime")))];
  const guestWorkspace = options.guestWorkspace ?? workspace;
  if (options.guestWorkspace !== undefined && process.platform !== "linux") throw new Error("guestWorkspace requires the Linux worker backend");
  if (typeof guestWorkspace !== "string" || !isAbsolute(guestWorkspace) || /[\x00-\x1f\x7f]/.test(guestWorkspace) || resolve(guestWorkspace) !== guestWorkspace) {
    throw new Error("guestWorkspace must be an absolute canonical text path");
  }
  if (guestWorkspace === "/" || [...linuxSystemPaths, "/proc", "/dev", "/tmp", "/etc", "/sys", "/run"].some(path => overlap(path, guestWorkspace)) ||
    readOnlyPaths.some(path => overlap(path, guestWorkspace))) {
    throw new Error("guestWorkspace overlaps a protected runtime mount");
  }
  for (const path of readOnlyPaths) {
    if (overlap(workspace, path)) throw new Error("Read-only runtime paths must not overlap the workspace");
    const dependency = within(dependencies, path) && path !== dependencies;
    const bootstrapFile = within(bootstrap, path) && lstatSync(path).isFile();
    if (overlap(ROOT, path) && !dependency && !bootstrapFile) throw new Error("Runtime mount exposes harness private data");
    // Host-approved does not mean that an entire home, temporary tree or credential profile is admissible.
    if (!dependency && !bootstrapFile && !systemContains(path) && !lstatSync(path).isFile()) {
      throw new Error("Non-system runtime mounts must be exact files or harness dependency subtrees");
    }
    if (!dependency && path.split(sep).some(part => /^\.(?:ssh|aws|azure|config|omp|gnupg|local|mozilla|cache)$/.test(part))) {
      throw new Error("Credential profile paths cannot be runtime mounts");
    }
    if (lstatSync(path).isFile() && /(^|\/)(?:\.env(?:\.[^/]*)?|auth\.json|credentials(?:\.[^/]*)?|id_(?:rsa|ed25519|ecdsa)|[^/]*\.(?:sqlite|db))$/i.test(path)) {
      throw new Error("Credential and corpus files cannot be runtime mounts");
    }
  }
  const executable = canonicalPath(options.executable, "executable");
  if (!lstatSync(executable).isFile()) throw new Error("Worker executable must be a regular file");
  if (!systemContains(executable) && !within(workspace, executable) && !readOnlyPaths.some(path => within(path, executable))) {
    throw new Error("Worker executable requires an exact approved runtime mount");
  }
  if (!Array.isArray(options.args) || options.args.some(arg => typeof arg !== "string" || arg.includes("\0"))) throw new Error("Invalid worker arguments");
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(options.env ?? {})) {
    if (!Object.hasOwn(safeEnvironment, key) || typeof value !== "string" || /[\x00-\x1f\x7f]/.test(value)) throw new Error(`Unsafe worker environment variable: ${key}`);
    env[key] = value;
  }
  return { workspace, workspaceAccess, guestWorkspace, executable, readOnlyPaths, env,
    timeoutMs: positiveLimit(options.timeoutMs, 120_000, "timeoutMs"),
    maxOutputBytes: positiveLimit(options.maxOutputBytes, 1_048_576, "maxOutputBytes") };
}

function seatbelt(workspace: string, temp: string, runtime: readonly string[], access: WorkspaceAccess): string {
  const ancestors = new Set<string>(["/"]);
  for (const path of [workspace, temp, ...runtime]) {
    for (let parent = dirname(path); parent !== "/"; parent = dirname(parent)) ancestors.add(parent);
  }
  const read = [...darwinSystemPaths, "/dev", workspace, temp, ...runtime];
  return ["(version 1)", "(deny default)", "(allow process*)", "(allow file-read-metadata)",
    "(allow file-map-executable)",
    `(allow file-read-data ${[...ancestors].map(path => `(literal ${JSON.stringify(path)})`).join(" ")} ${read.map(path => `(subpath ${JSON.stringify(path)})`).join(" ")})`,
    `(allow file-write* ${access === "read-write" ? `(subpath ${JSON.stringify(workspace)}) ` : ""}(subpath ${JSON.stringify(temp)}) (literal "/dev/null") (literal "/dev/zero"))`,
    "(allow sysctl-read)",
    // No network operation is granted, including filesystem-addressed Unix sockets.
    '(allow mach-lookup (global-name "com.apple.system.logger"))',
  ].join("\n");
}

/** IP/abstract namespaces alone do not protect host pathname Unix sockets.
 * Only already-connected AF_UNIX stream/seqpacket pairs are admitted for child IPC. */
function socketFilter(): Buffer {
  const arch = process.arch === "arm64" ? { audit: 0xc00000b7, socketpair: 199, endpoints: [198, 200, 201, 202, 203, 242] } :
    process.arch === "x64" ? { audit: 0xc000003e, socketpair: 53, endpoints: [41, 42, 43, 49, 50, 288] } : undefined;
  if (!arch) throw new Error("Worker seccomp policy supports only Linux arm64 and x64");
  const allow = 0x7fff0000, deny = 0x00050001;
  const instructions: [number, number, number, number][] = [
    [0x20, 0, 0, 4], [0x15, 1, 0, arch.audit], [0x06, 0, 0, 0x80000000],
    [0x20, 0, 0, 0],
    // Reject alternate ABIs, including x32.
    [0x35, 0, 1, 0x40000000], [0x06, 0, 0, deny],
  ];
  // Pairs cannot acquire another peer or become addressable listeners, even
  // after shutdown/peer death. io_uring cannot create an alternate socket path.
  for (const syscall of [...arch.endpoints, 425]) instructions.push([0x15, 0, 1, syscall], [0x06, 0, 0, deny]);
  instructions.push([0x15, 1, 0, arch.socketpair], [0x06, 0, 0, allow]);
  const argumentEquals = (offset: number, value: number): void => {
    instructions.push([0x20, 0, 0, offset], [0x15, 1, 0, value], [0x06, 0, 0, deny]);
  };
  // seccomp_data arguments are 64-bit; validate both words before admitting IPC.
  argumentEquals(20, 0); argumentEquals(16, 1); // AF_UNIX
  argumentEquals(28, 0);
  instructions.push([0x20, 0, 0, 24], [0x54, 0, 0, 0xfff7f7ff], // only CLOEXEC/NONBLOCK flags
    [0x15, 2, 0, 1], [0x15, 1, 0, 5], [0x06, 0, 0, deny]); // exact STREAM or SEQPACKET
  argumentEquals(36, 0); argumentEquals(32, 0); // protocol 0
  instructions.push([0x06, 0, 0, allow]);
  const bytes = Buffer.alloc(instructions.length * 8);
  instructions.forEach(([code, jt, jf, k], index) => {
    const offset = index * 8;
    bytes.writeUInt16LE(code, offset); bytes[offset + 2] = jt; bytes[offset + 3] = jf; bytes.writeUInt32LE(k, offset + 4);
  });
  return bytes;
}
// Linux libc path differs between glibc (libc.so.6) and musl/Alpine (libc.musl-<arch>.so.1).
// Probe candidates for a common symbol so the private-temp cleanup works on both; the 64-bit
// dirent layout (d_name offset 19, AT_REMOVEDIR 0x200) is identical across glibc and musl.
function resolveLinuxLibc(): string {
  const machine = process.arch === "arm64" ? "aarch64" : "x86_64";
  const candidates = ["libc.so.6", `/lib/${machine}-linux-gnu/libc.so.6`, `/usr/lib/${machine}-linux-gnu/libc.so.6`,
    `libc.musl-${machine}.so.1`, `/lib/libc.musl-${machine}.so.1`, `/usr/lib/libc.musl-${machine}.so.1`];
  for (const candidate of candidates) {
    try { const probe = dlopen(candidate, { __errno_location: { args: [], returns: "ptr" } }); probe.close(); return candidate; }
    catch { /* try the next candidate */ }
  }
  throw new Error("No usable libc (glibc libc.so.6 or musl libc.musl-*.so.1) found for worker temp cleanup");
}

function removePrivateTemp(path: string): void {
  // All recursion is relative to pinned, no-follow directory descriptors. A
  // surviving daemon cannot swap a checked path for a symlink to host data.
  // Do not chmod worker-controlled paths: unreadable directories are a surfaced
  // cleanup failure, not a reason to broaden host filesystem authority.
  const library = process.platform === "darwin" ? "/usr/lib/libSystem.B.dylib" : resolveLinuxLibc();
  const libc = dlopen(library, {
    openat: { args: ["i32", "buffer", "i32"], returns: "i32" },
    unlinkat: { args: ["i32", "buffer", "i32"], returns: "i32" },
    fdopendir: { args: ["i32"], returns: "ptr" },
    readdir: { args: ["ptr"], returns: "ptr" },
    closedir: { args: ["ptr"], returns: "i32" },
  });
  const darwinErrno = process.platform === "darwin" ? dlopen(library, { __error: { args: [], returns: "ptr" } }) : null;
  const linuxErrno = process.platform === "linux" ? dlopen(library, { __errno_location: { args: [], returns: "ptr" } }) : null;
  try {
    const address = darwinErrno ? darwinErrno.symbols.__error() : linuxErrno!.symbols.__errno_location();
    if (!address) throw new Error("Private temp cleanup cannot access libc errno");
    const errno = new Int32Array(toArrayBuffer(address, 0, 4));
    const directoryFlags = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
    const directoryRemoval = process.platform === "darwin" ? 0x80 : 0x200;
    const nameOffset = process.platform === "darwin" ? 21 : 19;
    const clearDirectory = (fd: number): void => {
      const stream = libc.symbols.fdopendir(fd);
      if (!stream) {
        const code = errno[0];
        closeSync(fd);
        throw new Error(`Private temp fdopendir failed (errno ${code})`);
      }
      try {
        while (true) {
          errno[0] = 0;
          const entry = libc.symbols.readdir(stream);
          if (!entry) {
            if (errno[0] !== 0) throw new Error(`Private temp readdir failed (errno ${errno[0]})`);
            break;
          }
          const recordLength = new DataView(toArrayBuffer(entry, 16, 2)).getUint16(0, true);
          if (recordLength <= nameOffset) throw new Error("Private temp readdir returned an invalid record");
          const rawName = new Uint8Array(toArrayBuffer(entry, nameOffset, recordLength - nameOffset));
          const length = rawName.indexOf(0);
          if (length < 1) throw new Error("Private temp readdir returned an invalid filename");
          if (rawName[0] === 46 && (length === 1 || length === 2 && rawName[1] === 46)) continue;
          // Preserve arbitrary POSIX filename bytes instead of lossy UTF-8 decoding.
          const encoded = Buffer.from(rawName.subarray(0, length + 1));
          // unlinkat without AT_REMOVEDIR removes a leaf/symlink, never follows it.
          if (libc.symbols.unlinkat(fd, encoded, 0) === 0) continue;
          const child = libc.symbols.openat(fd, encoded, directoryFlags);
          if (child < 0) throw new Error(`Private temp openat failed (errno ${errno[0]})`);
          clearDirectory(child);
          if (libc.symbols.unlinkat(fd, encoded, directoryRemoval) !== 0) throw new Error(`Private temp unlinkat failed (errno ${errno[0]})`);
        }
      } finally {
        if (libc.symbols.closedir(stream) !== 0) throw new Error(`Private temp closedir failed (errno ${errno[0]})`);
      }
    };
    let fd: number;
    try { fd = openSync(path, directoryFlags); }
    catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return; throw error; }
    clearDirectory(fd);
    // The private parent is trusted; rmdir removes only the final directory entry
    // and will fail, rather than traverse, if the root was replaced by a symlink.
    rmdirSync(path);
  } finally {
    darwinErrno?.close();
    linuxErrno?.close();
    libc.close();
  }
}

// Only these fixed scripts execute outside the sandbox. Untrusted executable/args
// remain positional parameters; the guardian control descriptors never reach them.
const supervisorScript = `
guardian_script=$1
shift
/bin/sh -c "$guardian_script" harness-worker-guardian "$$" 0</dev/null 4>&- 5>&- &
IFS= read -r launch <&4 || exit 125
[ "$launch" = run ] || exit 125
exec 3>&- 4>&-
exec "$@"
`;
const guardianScript = `
group=$(/bin/ps -o pgid= -p "$$") || { printf 'group-query-failed\\n' >&3; exit 125; }
if [ "$((group))" -ne "$1" ]; then printf 'group-mismatch\\n' >&3; exit 125; fi
printf 'ready\\n' >&3 || exit 125
IFS= read -r instruction <&3
# Our own live group membership pins its identity even after the leader exits.
# POSIX kill(0, SIGKILL), via the shell builtin, never passes a negative PID to Bun.
kill -KILL 0
printf 'kill-failed\\n' >&3
exit 125
`;

interface WorkerState {
  stdout: Buffer[];
  stderr: Buffer[];
  timedOut: boolean;
  truncated: boolean;
  errors: Error[];
}
const states = new WeakMap<ChildProcessWithoutNullStreams, WorkerState>();

/**
 * No fallback: unavailable sandbox facilities fail before payload execution.
 * Seatbelt provides filesystem/network confinement, not complete daemon teardown:
 * a macOS descendant can escape its process group. Release workbench execution
 * must use the Linux VM backend; local Darwin execution is for owned boundary tests.
 */
export function spawnIsolatedWorker(options: IsolatedWorkerOptions): IsolatedWorker {
  const policy = validate(options);
  if (options.signal?.aborted) throw new DOMException("Worker cancelled before launch", "AbortError");
  if (process.platform !== "darwin" && process.platform !== "linux") throw new Error("No supported worker isolation backend on this platform");
  const isolation: WorkerIsolation = process.platform === "darwin" ? "darwin-seatbelt" : "linux-bwrap";
  const launcher = isolation === "darwin-seatbelt" ? "/usr/bin/sandbox-exec" : "/usr/bin/bwrap";
  if (!existsSync(launcher)) throw new Error(`Required worker sandbox is unavailable: ${launcher}`);
  const temp = mkdtempSync(join(realpathSync(tmpdir()), "harness-worker-"));
  let seccompFd: number | undefined;
  let child: ChildProcessWithoutNullStreams;
  try {
    const workerTemp = isolation === "linux-bwrap" ? "/tmp" : temp;
    mkdirSync(join(temp, "home"), { mode: 0o700 });
    const env = { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", LANG: "C", ...policy.env,
      HOME: join(workerTemp, "home"), TMPDIR: workerTemp, TMP: workerTemp, TEMP: workerTemp,
      XDG_CACHE_HOME: join(workerTemp, "home/.cache"), XDG_CONFIG_HOME: join(workerTemp, "home/.config"),
      XDG_DATA_HOME: join(workerTemp, "home/.local/share"), XDG_STATE_HOME: join(workerTemp, "home/.local/state"),
      BUN_INSTALL_CACHE_DIR: join(workerTemp, "home/.bun-cache"), DO_NOT_TRACK: "1", OTEL_SDK_DISABLED: "true" };
    let args: string[];
    if (isolation === "darwin-seatbelt") {
      args = ["-p", seatbelt(policy.workspace, temp, policy.readOnlyPaths, policy.workspaceAccess), policy.executable, ...options.args];
    } else {
      const filter = join(temp, "network.seccomp");
      writeFileSync(filter, socketFilter(), { mode: 0o600 });
      seccompFd = openSync(filter, "r");
      args = ["--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv"];
      for (const path of linuxSystemPaths) if (existsSync(path)) {
        if (lstatSync(path).isSymbolicLink()) args.push("--symlink", realpathSync(path), path);
        else args.push("--ro-bind", path, path);
      }
      args.push("--proc", "/proc", "--dev", "/dev", "--bind", temp, "/tmp");
      for (const path of policy.readOnlyPaths) {
        if (!systemContains(path)) args.push("--ro-bind", path, path);
      }
      args.push(policy.workspaceAccess === "read-only" ? "--ro-bind" : "--bind", policy.workspace, policy.guestWorkspace, "--chdir", policy.guestWorkspace, "--seccomp", "5");
      args.push("--remount-ro", "/");
      for (const [key, value] of Object.entries(env)) args.push("--setenv", key, value);
      const executable = within(policy.workspace, policy.executable)
        ? resolve(policy.guestWorkspace, relative(policy.workspace, policy.executable)) : policy.executable;
      args.push("--", executable, ...options.args);
    }
    child = spawn("/bin/sh", ["-c", supervisorScript, "harness-worker-supervisor", guardianScript, launcher, ...args], {
      cwd: policy.workspace, env, detached: true,
      stdio: seccompFd === undefined ? ["pipe", "pipe", "pipe", "pipe", "pipe"] : ["pipe", "pipe", "pipe", "pipe", "pipe", seccompFd],
    }) as ChildProcessWithoutNullStreams;
  } catch (error) {
    try { removePrivateTemp(temp); }
    catch (cleanupError) { throw new AggregateError([error, cleanupError], "Worker launch and private temp cleanup failed"); }
    throw error;
  } finally { if (seccompFd !== undefined) closeSync(seccompFd); }

  const state: WorkerState = { stdout: [], stderr: [], timedOut: false, truncated: false, errors: [] };
  states.set(child, state);
  const control = child.stdio[3] as Duplex;
  const launch = child.stdio[4] as Duplex;
  let closed = false;
  let stopping = false;
  let guardianReady = false;
  let readyBuffer = "";
  let bytes = 0;
  const stopGroup = () => {
    if (closed || stopping) return;
    stopping = true;
    // EOF is private authority to terminate. The live guardian signals its own
    // group, so no host callback can target a reaped/reused PID or PGID.
    control.end();
    if (!guardianReady) launch.end();
  };
  child.on("error", error => { state.errors.push(error); stopGroup(); });
  control.on("error", error => child.emit("error", new Error("Worker guardian control failed", { cause: error })));
  launch.on("error", error => child.emit("error", new Error("Worker launch control failed", { cause: error })));
  control.once("end", () => {
    if (!stopping && !closed) child.emit("error", new Error("Worker isolation guardian exited unexpectedly"));
  });
  control.on("data", (chunk: Buffer | string) => {
    readyBuffer += chunk.toString();
    if (readyBuffer.length > 256) {
      child.emit("error", new Error("Worker guardian returned an invalid handshake"));
      return;
    }
    if (!readyBuffer.includes("\n")) return;
    if (readyBuffer !== "ready\n" || guardianReady) {
      child.emit("error", new Error(`Worker guardian failed: ${readyBuffer.trim()}`));
      return;
    }
    guardianReady = true;
    readyBuffer = "";
    if (!stopping) launch.end("run\n");
  });
  const collect = (stream: "stdout" | "stderr", chunk: Buffer | string) => {
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    const allowed = Math.max(0, policy.maxOutputBytes - bytes);
    if (allowed > 0) state[stream].push(Buffer.from(data.subarray(0, allowed)));
    bytes += Math.min(allowed, data.length);
    if (data.length > allowed) { state.truncated = true; stopGroup(); }
  };
  child.stdout.on("data", chunk => collect("stdout", chunk));
  child.stderr.on("data", chunk => collect("stderr", chunk));
  const timer = setTimeout(() => { state.timedOut = true; stopGroup(); }, policy.timeoutMs);
  timer.unref();
  const abort = () => stopGroup();
  options.signal?.addEventListener("abort", abort, { once: true });
  child.once("exit", stopGroup);
  child.once("close", () => {
    closed = true;
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", abort);
    control.destroy();
    launch.destroy();
    if (!guardianReady && state.errors.length === 0) child.emit("error", new Error("Worker exited before its isolation guardian was ready"));
    try { removePrivateTemp(temp); }
    catch (error) { child.emit("error", new Error("Worker private temp cleanup failed", { cause: error })); }
  });
  if (options.signal?.aborted) abort();
  return { process: child, isolation, dispose: stopGroup };
}

export async function runIsolatedWorker(options: IsolatedWorkerOptions): Promise<IsolatedWorkerResult> {
  const worker = spawnIsolatedWorker(options);
  const state = states.get(worker.process)!;
  worker.process.stdin.end();
  const { promise, resolve: resolveResult, reject } = Promise.withResolvers<IsolatedWorkerResult>();
  worker.process.once("close", (exitCode, signal) => {
    if (state.errors.length) { reject(new AggregateError(state.errors, "Isolated worker lifecycle failed")); return; }
    resolveResult({ exitCode, signal, stdout: Buffer.concat(state.stdout).toString("utf8"),
      stderr: Buffer.concat(state.stderr).toString("utf8"), timedOut: state.timedOut,
      truncated: state.truncated, isolation: worker.isolation });
  });
  return promise;
}
