import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createServer, type Server } from "node:net";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ROOT } from "../src/paths";
import { runIsolatedWorker, spawnIsolatedWorker, type IsolatedWorker, type IsolatedWorkerOptions } from "../src/worker-isolation";
import { dlopen, read } from "bun:ffi";

const cleanup: string[] = [];
const workers: IsolatedWorker[] = [];
const listeners: Server[] = [];
afterEach(() => {
  for (const worker of workers.splice(0)) worker.dispose();
  for (const listener of listeners.splice(0)) listener.close();
  for (const path of cleanup.splice(0)) rmSync(path, { recursive: true, force: true });
});
function fixture(): IsolatedWorkerOptions {
  const scratch = process.platform === "linux" ? "/var/tmp" : process.platform === "darwin" ? "/private/tmp" : tmpdir();
  const workspace = mkdtempSync(join(realpathSync(scratch), "isolation-fixture-"));
  cleanup.push(workspace);
  return { workspace, executable: realpathSync("/bin/sh"), args: ["-c", "printf ready"], timeoutMs: 10_000 };
}
function javascript(options: IsolatedWorkerOptions, source: string): IsolatedWorkerOptions {
  const executable = realpathSync(process.execPath);
  return { ...options, executable, readOnlyPaths: [executable], args: ["-e", source] };
}
function expectNotRunning(pid: number): void {
  expect(Number.isSafeInteger(pid) && pid > 0).toBe(true);
  const observed = spawnSync("/bin/ps", ["-o", "stat=", "-p", String(pid)], {
    encoding: "utf8", env: { PATH: "/usr/bin:/bin", LANG: "C" },
  });
  if (observed.error) throw observed.error;
  expect([0, 1]).toContain(observed.status);
  // A reparented zombie is dead and cannot execute; its new parent owns reaping.
  expect(observed.stdout.trim() === "" || /^Z/.test(observed.stdout.trim())).toBe(true);
}
// Supported hosts must actually have working isolation. Missing bwrap/seatbelt is a failure,
// not a skipped green smoke test or an unsandboxed fallback.
const sandboxTest = process.platform === "darwin" || process.platform === "linux" ? test : test.skip;
const linuxSandboxTest = process.platform === "linux" ? test : test.skip;

test("policy rejects private roots, broad runtime mounts and non-canonical paths before spawning", () => {
  const options = fixture();
  for (const workspace of [ROOT, join(ROOT, "harness"), join(ROOT, ".state"), "/", "/usr"]) {
    expect(() => spawnIsolatedWorker({ ...options, workspace })).toThrow();
  }
  for (const path of [ROOT, join(ROOT, "harness"), join(ROOT, "harness/src"), join(ROOT, "harness/package.json"), realpathSync(tmpdir()), options.workspace]) {
    expect(() => spawnIsolatedWorker({ ...options, readOnlyPaths: [path] })).toThrow();
  }
  const alias = join(options.workspace, "alias");
  symlinkSync(options.workspace, alias);
  expect(() => spawnIsolatedWorker({ ...options, workspace: alias })).toThrow("Symlinked");
  expect(() => spawnIsolatedWorker({ ...options, readOnlyPaths: [alias] })).toThrow("Symlinked");
  const executableAlias = join(options.workspace, "shell");
  symlinkSync(options.executable, executableAlias);
  expect(() => spawnIsolatedWorker({ ...options, executable: executableAlias })).toThrow("Symlinked");
  const runtime = join(options.workspace, "unapproved-runtime");
  writeFileSync(runtime, "runtime");
  // A sibling exact executable still requires an explicit host runtime grant.
  const other = fixture();
  expect(() => spawnIsolatedWorker({ ...other, executable: runtime })).toThrow("approved runtime mount");
});

test("policy rejects environment authority, sockets, invalid bounds and pre-launch cancellation", () => {
  const options = fixture();
  for (const key of ["HOME", "PATH", "HARNESS_API_KEY", "SSH_AUTH_SOCK", "HTTP_PROXY", "NODE_OPTIONS", "DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "BUN_OPTIONS", "TOKEN", "toString"]) {
    expect(() => spawnIsolatedWorker({ ...options, env: { [key]: "unsafe" } })).toThrow("Unsafe worker environment");
  }
  expect(() => spawnIsolatedWorker({ ...options, env: { LANG: "C\0bad" } })).toThrow();
  for (const limit of [0, -1, 1.5, Infinity, NaN]) {
    expect(() => spawnIsolatedWorker({ ...options, timeoutMs: limit })).toThrow("positive safe integer");
    expect(() => spawnIsolatedWorker({ ...options, maxOutputBytes: limit })).toThrow("positive safe integer");
  }
  expect(() => spawnIsolatedWorker({ ...options, args: ["bad\0argument"] })).toThrow("arguments");
  for (const workspaceAccess of [null, "inherit"]) {
    expect(() => { workers.push(spawnIsolatedWorker({ ...options, workspaceAccess: workspaceAccess as never })); }).toThrow();
  }
  const controller = new AbortController(); controller.abort();
  expect(() => spawnIsolatedWorker({ ...options, signal: controller.signal })).toThrow("cancelled before launch");
});

sandboxTest("read-only workspace grants permit reads and private temp IO but deny workspace mutations", async () => {
  const options = { ...fixture(), workspaceAccess: "read-only" as const };
  const file = join(options.workspace, "original.txt");
  writeFileSync(file, "original");
  const source = `
    const fs = require('node:fs');
    const original = fs.readFileSync('original.txt', 'utf8');
    let denied = 0;
    for (const path of ['original.txt', 'created.txt']) {
      try { fs.writeFileSync(path, 'unexpected'); } catch { denied++; }
    }
    const temp = process.env.TMPDIR + '/owned-private-temp';
    fs.writeFileSync(temp, 'private-temp');
    console.log(JSON.stringify({original, denied, temp:fs.readFileSync(temp, 'utf8')}));
  `;
  const result = await runIsolatedWorker(javascript(options, source));
  expect(result.exitCode).toBe(0);
  expect(JSON.parse(result.stdout)).toEqual({ original: "original", denied: 2, temp: "private-temp" });
  expect(readFileSync(file, "utf8")).toBe("original");
  expect(existsSync(join(options.workspace, "created.txt"))).toBe(false);
});

sandboxTest("real sandbox allows workspace IO and child execution but not protected or sibling reads", async () => {
  const options = fixture();
  const sibling = fixture();
  const forbidden = join(sibling.workspace, "owned-private-marker");
  writeFileSync(forbidden, "not-visible-to-worker");
  const escape = join(options.workspace, "escape");
  symlinkSync(forbidden, escape);
  const source = `
    const fs = require('node:fs');
    const cp = require('node:child_process');
    const denied = [];
    for (const path of ${JSON.stringify([forbidden, join(ROOT, "harness/package.json"), escape])}) {
      try { fs.readFileSync(path); denied.push(false); } catch { denied.push(true); }
    }
    let writeDenied = false;
    try { fs.writeFileSync(${JSON.stringify(forbidden)}, 'overwrite'); } catch { writeDenied = true; }
    fs.writeFileSync('allowed.txt', 'workspace-content');
    fs.writeFileSync(process.env.TMPDIR + '/private.txt', 'private-temp');
    fs.mkdirSync(process.env.TMPDIR + '/nested');
    fs.writeFileSync(process.env.TMPDIR + '/nested/file', 'scratch');
    fs.symlinkSync(${JSON.stringify(forbidden)}, process.env.TMPDIR + '/outside-link');
    const child = cp.spawnSync('/bin/sh', ['-c', 'printf child-ok'], { encoding: 'utf8' });
    console.log(JSON.stringify({ cwd: process.cwd(), denied, writeDenied, value: fs.readFileSync('allowed.txt', 'utf8'), child: child.stdout, childStatus: child.status, home: process.env.HOME, temp: process.env.TMPDIR, leaked: Object.keys(process.env).filter(k => k.startsWith('HARNESS_') || k === 'SSH_AUTH_SOCK') }));
  `;
  const result = await runIsolatedWorker(javascript(options, source));
  expect(result.exitCode).toBe(0);
  expect(result.timedOut).toBe(false);
  expect(result.truncated).toBe(false);
  expect(result.isolation).toBe(process.platform === "darwin" ? "darwin-seatbelt" : "linux-bwrap");
  const observed = JSON.parse(result.stdout);
  expect(observed).toMatchObject({ cwd: options.workspace, denied: [true, true, true], writeDenied: true, value: "workspace-content", child: "child-ok", childStatus: 0, leaked: [] });
  expect(readFileSync(join(options.workspace, "allowed.txt"), "utf8")).toBe("workspace-content");
  expect(readFileSync(forbidden, "utf8")).toBe("not-visible-to-worker");
  if (process.platform === "darwin") expect(existsSync(observed.temp)).toBe(false);
  else expect(observed.temp).toBe("/tmp");
});

sandboxTest("read-only exact runtime files are readable but not writable", async () => {
  const options = fixture();
  const runtime = fixture();
  const file = join(runtime.workspace, "bootstrap.js");
  writeFileSync(file, "approved-bootstrap");
  const worker = javascript(options, `
    const fs = require('node:fs'); const p = ${JSON.stringify(file)};
    let denied = false; try { fs.writeFileSync(p, 'overwrite'); } catch { denied = true; }
    console.log(JSON.stringify({ value: fs.readFileSync(p, 'utf8'), denied }));
  `);
  const result = await runIsolatedWorker({ ...worker, readOnlyPaths: [...worker.readOnlyPaths!, file] });
  expect(result.exitCode).toBe(0);
  expect(JSON.parse(result.stdout)).toEqual({ value: "approved-bootstrap", denied: true });
  expect(readFileSync(file, "utf8")).toBe("approved-bootstrap");
});

sandboxTest("real sandbox denies owned loopback and filesystem Unix socket egress", async () => {
  const options = fixture();
  let contacts = 0;
  const tcp = createServer(socket => { contacts++; socket.end("host"); }); listeners.push(tcp);
  const listening = Promise.withResolvers<void>();
  tcp.once("error", listening.reject); tcp.listen(0, "127.0.0.1", listening.resolve); await listening.promise;
  const address = tcp.address();
  if (!address || typeof address === "string") throw new Error("Owned TCP fixture did not bind");
  const socketPath = join(options.workspace, "host.sock");
  const unix = createServer(socket => { contacts++; socket.end("host"); }); listeners.push(unix);
  const unixListening = Promise.withResolvers<void>();
  unix.once("error", unixListening.reject); unix.listen(socketPath, unixListening.resolve); await unixListening.promise;
  const result = await runIsolatedWorker(javascript(options, `
    const net = require('node:net');
    async function attempt(destination) {
      const done = Promise.withResolvers();
      let socket;
      try {
        socket = net.connect(destination);
        socket.once('connect', () => { socket.destroy(); done.resolve(false); });
        socket.once('error', () => done.resolve(true));
        socket.setTimeout(500, () => { socket.destroy(); done.resolve(true); });
      } catch { done.resolve(true); }
      return done.promise;
    }
    Promise.all([attempt({host:'127.0.0.1', port:${address.port}}), attempt({path:${JSON.stringify(socketPath)}})]).then(denied => console.log(JSON.stringify(denied)));
  `));
  expect(result.exitCode).toBe(0);
  expect(JSON.parse(result.stdout)).toEqual([true, true]);
  expect(contacts).toBe(0);
});

sandboxTest("deadline kills the worker process group and cleans its private temp", async () => {
  const options = fixture();
  // Exercise the real OS deadline; fake time cannot drive the child process.
  const result = await runIsolatedWorker({ ...options, timeoutMs: 250, args: ["-c", 'printf "%s\\n" "$TMPDIR"; sleep 30 & wait'] });
  expect(result.timedOut).toBe(true);
  expect(result.exitCode).not.toBe(0);
  expect(result.truncated).toBe(false);
  if (process.platform === "darwin" && result.stdout.trim()) expect(existsSync(result.stdout.trim())).toBe(false);
});

sandboxTest("cancellation and dispose kill background children rather than retaining pipes", async () => {
  for (const action of ["abort", "dispose"] as const) {
    const options = fixture();
    const controller = new AbortController();
    const worker = spawnIsolatedWorker({ ...options, signal: controller.signal,
      args: ["-c", '(sleep 30) & printf "%s" "$!" > child.pid; printf "ready\\n"; wait'] });
    workers.push(worker);
    worker.process.stdin.end();
    const closed = Promise.withResolvers<{ code: number | null; signal: string | null }>();
    worker.process.once("error", closed.reject);
    worker.process.once("close", (code, signal) => closed.resolve({ code, signal }));
    let ready = false;
    worker.process.stdout.once("data", () => {
      ready = true;
      if (action === "abort") controller.abort(); else worker.dispose();
    });
    const result = await closed.promise;
    expect(ready).toBe(true);
    expect(result.code).not.toBe(0);
    expectNotRunning(worker.process.pid!);
    // Linux's worker PID is namespace-local; do not interpret it as a host PID.
    if (process.platform === "darwin") expectNotRunning(Number(readFileSync(join(options.workspace, "child.pid"), "utf8")));
    worker.dispose(); // Idempotent after exit, never targets a reused PID.
  }
});

sandboxTest("normal leader exit cleans orphaned descendants while preserving its exit code", async () => {
  const options = fixture();
  const worker = spawnIsolatedWorker({ ...options,
    args: ["-c", '(sleep 30) & printf "%s" "$!" > child.pid; exit 7'] });
  workers.push(worker);
  worker.process.stdin.end();
  const closed = Promise.withResolvers<number | null>();
  worker.process.once("error", closed.reject);
  worker.process.once("close", code => closed.resolve(code));
  expect(await closed.promise).toBe(7);
  expectNotRunning(worker.process.pid!);
  if (process.platform === "darwin") expectNotRunning(Number(readFileSync(join(options.workspace, "child.pid"), "utf8")));
  worker.dispose();
});

sandboxTest("combined stdout/stderr output bounds stop an unbounded producer", async () => {
  const options = fixture();
  const result = await runIsolatedWorker({ ...options, maxOutputBytes: 128,
    args: ["-c", 'while :; do printf 0123456789abcdef; printf fedcba9876543210 >&2; done'] });
  expect(result.truncated).toBe(true);
  expect(result.timedOut).toBe(false);
  expect(Buffer.byteLength(result.stdout) + Buffer.byteLength(result.stderr)).toBe(128);
  expect(result.exitCode).not.toBe(0);
});

test("guest workspace admission rejects runtime masking and non-canonical path text", () => {
  const options = fixture();
  if (process.platform !== "linux") {
    expect(() => spawnIsolatedWorker({ ...options, guestWorkspace: "/logical-workspace" })).toThrow("Linux worker backend");
    return;
  }
  for (const guestWorkspace of ["/", "/usr", "/usr/alias", "/bin", "/sbin", "/lib", "/lib64", "/proc", "/dev", "/tmp", "/tmp/nested", "/etc", "/sys", "/run", "relative", "/logical/../alias", "/logical/", "/logical\0bad"]) {
    expect(() => spawnIsolatedWorker({ ...options, guestWorkspace })).toThrow("guestWorkspace");
  }
  const runtime = fixture();
  const file = join(runtime.workspace, "runtime.js");
  writeFileSync(file, "approved runtime");
  expect(() => spawnIsolatedWorker({ ...options, readOnlyPaths: [file], guestWorkspace: runtime.workspace })).toThrow("runtime mount");
});

linuxSandboxTest("Linux mounts physical workspace at its admitted logical guest cwd", async () => {
  const options = fixture();
  const guestWorkspace = `/harness-logical-workspace/${options.workspace.split("/").pop()}`;
  const result = await runIsolatedWorker({ ...options, guestWorkspace,
    args: ["-c", 'pwd; printf logical-write > output.txt; test ! -e "$1"', "worker", options.workspace] });
  expect(result.exitCode).toBe(0);
  expect(result.stdout.trim()).toBe(guestWorkspace);
  expect(readFileSync(join(options.workspace, "output.txt"), "utf8")).toBe("logical-write");
});

linuxSandboxTest("Linux denies datagram socketpair pathname egress to an owned host socket", async () => {
  const options = fixture();
  const socketPath = join(options.workspace, "owned-dgram.sock");
  const host = dlopen("libc.so.6", {
    socket: { args: ["i32", "i32", "i32"], returns: "i32" },
    bind: { args: ["i32", "buffer", "i32"], returns: "i32" },
    recv: { args: ["i32", "buffer", "u64", "i32"], returns: "i64_fast" },
    close: { args: ["i32"], returns: "i32" },
    __errno_location: { args: [], returns: "ptr" },
  });
  let fd = -1;
  try {
    fd = host.symbols.socket(1, 2 | 2048, 0); // AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK
    expect(fd).toBeGreaterThanOrEqual(0);
    const address = Buffer.alloc(110);
    address.writeUInt16LE(1, 0);
    const bytes = address.write(socketPath, 2, 107, "utf8");
    expect(bytes).toBe(Buffer.byteLength(socketPath));
    expect(host.symbols.bind(fd, address, bytes + 3)).toBe(0);
    const result = await runIsolatedWorker(javascript(options, `
      const { dlopen, read } = require('bun:ffi');
      const libc = dlopen('libc.so.6', {
        socketpair: {args:['i32','i32','i32','buffer'], returns:'i32'},
        sendto: {args:['i32','buffer','u64','i32','buffer','i32'], returns:'i64_fast'},
        close: {args:['i32'],returns:'i32'}, __errno_location:{args:[],returns:'ptr'}
      });
      const pair = Buffer.alloc(8);
      const rc = libc.symbols.socketpair(1, 2, 0, pair);
      const errno = read.i32(libc.symbols.__errno_location());
      if (rc === 0) {
        const address = Buffer.alloc(110); address.writeUInt16LE(1, 0);
        const length = address.write(${JSON.stringify(socketPath)}, 2, 107, 'utf8');
        libc.symbols.sendto(pair.readInt32LE(0), Buffer.from('x'), 1, 0, address, length + 3);
        libc.symbols.close(pair.readInt32LE(0)); libc.symbols.close(pair.readInt32LE(4));
      }
      console.log(JSON.stringify({rc, errno}));
      libc.close();
    `));
    expect(result.exitCode).toBe(0);
    expect(JSON.parse(result.stdout)).toEqual({ rc: -1, errno: 1 }); // EPERM from seccomp
    expect(Number(host.symbols.recv(fd, Buffer.alloc(8), 8, 0x40))).toBe(-1);
    expect(read.i32(host.symbols.__errno_location()!)).toBe(11); // EAGAIN, no datagram received
  } finally {
    if (fd >= 0) host.symbols.close(fd);
    host.close();
  }
});

for (const ipcType of [1, 5]) linuxSandboxTest(`Linux admits connected ${ipcType === 1 ? "stream" : "seqpacket"} IPC without host pathname redirection`, async () => {
  const options = fixture();
  const socketPath = join(options.workspace, "owned-ipc.sock");
  const host = dlopen("libc.so.6", {
    socket: { args: ["i32", "i32", "i32"], returns: "i32" },
    bind: { args: ["i32", "buffer", "i32"], returns: "i32" },
    listen: { args: ["i32", "i32"], returns: "i32" },
    accept4: { args: ["i32", "ptr", "ptr", "i32"], returns: "i32" },
    close: { args: ["i32"], returns: "i32" },
    __errno_location: { args: [], returns: "ptr" },
  });
  let fd = -1;
  try {
    fd = host.symbols.socket(1, ipcType | 0x800 | 0x80000, 0);
    expect(fd).toBeGreaterThanOrEqual(0);
    const address = Buffer.alloc(110); address.writeUInt16LE(1, 0);
    const length = address.write(socketPath, 2, 107, "utf8");
    expect(length).toBe(Buffer.byteLength(socketPath));
    expect(host.symbols.bind(fd, address, length + 3)).toBe(0);
    expect(host.symbols.listen(fd, 8)).toBe(0);
    const result = await runIsolatedWorker(javascript(options, `
      const { dlopen, read } = require('bun:ffi');
      const libc = dlopen('libc.so.6', {
        socketpair: {args:['i32','i32','i32','buffer'],returns:'i32'},
        connect: {args:['i32','buffer','i32'],returns:'i32'},
        bind: {args:['i32','buffer','i32'],returns:'i32'},
        listen: {args:['i32','i32'],returns:'i32'},
        accept4: {args:['i32','ptr','ptr','i32'],returns:'i32'},
        sendto: {args:['i32','buffer','u64','i32','buffer','i32'],returns:'i64_fast'},
        write: {args:['i32','buffer','u64'],returns:'i64_fast'},
        recv: {args:['i32','buffer','u64','i32'],returns:'i64_fast'},
        shutdown: {args:['i32','i32'],returns:'i32'},
        close: {args:['i32'],returns:'i32'},
        syscall: {args:['i64','u64','u64','u64','buffer'],returns:'i64_fast'},
        __errno_location: {args:[],returns:'ptr'}
      });
      const address = Buffer.alloc(110); address.writeUInt16LE(1, 0);
      const length = address.write(${JSON.stringify(socketPath)}, 2, 107, 'utf8');
      const unspecified = Buffer.alloc(2); // AF_UNSPEC must not disconnect either connection-oriented pair.
      function attempt(operation) {
        const rc = Number(operation());
        return {rc, errno: rc < 0 ? read.i32(libc.symbols.__errno_location()) : 0};
      }
      const allowed = [];
      for (const flags of [0, 0x800, 0x80000, 0x800 | 0x80000]) {
        const type = ${ipcType} | flags;
        const pair = Buffer.alloc(8);
        const created = attempt(() => libc.symbols.socketpair(1, type, 0, pair));
        if (created.rc !== 0) throw new Error('Connected IPC pair rejected: ' + JSON.stringify(created));
        const a = pair.readInt32LE(0), b = pair.readInt32LE(4);
        const bind = attempt(() => libc.symbols.bind(a, address, length + 3));
        const listen = attempt(() => libc.symbols.listen(a, 8));
        const accept = attempt(() => libc.symbols.accept4(a, null, null, 0x800 | 0x80000));
        const received = Buffer.alloc(4);
        const written = Number(libc.symbols.write(a, Buffer.from('pair'), 4));
        const readCount = Number(libc.symbols.recv(b, received, 4, 0x40));
        const connect = attempt(() => libc.symbols.connect(a, address, length + 3));
        const sendto = attempt(() => libc.symbols.sendto(a, Buffer.from('x'), 1, 0x4040, address, length + 3));
        const peerByte = Buffer.alloc(1);
        const sentToPeer = Number(libc.symbols.recv(b, peerByte, 1, 0x40));
        const disconnect = attempt(() => libc.symbols.connect(a, unspecified, 2));
        const reconnect = attempt(() => libc.symbols.connect(a, address, length + 3));
        const shutdown = attempt(() => libc.symbols.shutdown(a, 2));
        const afterShutdown = attempt(() => libc.symbols.connect(a, address, length + 3));
        libc.symbols.close(b);
        const afterClose = attempt(() => libc.symbols.connect(a, address, length + 3));
        const sendAfterClose = attempt(() => libc.symbols.sendto(a, Buffer.from('x'), 1, 0x4040, address, length + 3));
        libc.symbols.close(a);
        allowed.push({type, bind, listen, accept, written, readCount, value:received.toString(), connect, sendto, sentToPeer, peerByte:peerByte.toString(), disconnect, reconnect, shutdown, afterShutdown, afterClose, sendAfterClose});
      }
      const denied = [];
      const number = process.arch === 'arm64' ? 199n : 53n;
      for (const [name, domain, type, protocol] of [
        ['dgram',1n,2n,0n], ['raw',1n,3n,0n], ['inet',2n,1n,0n],
        ['protocol',1n,1n,1n], ['unknown-type-flag',1n,0x40000001n,0n],
        ['domain-high-word',0x100000001n,1n,0n],
        ['type-high-word',1n,0x100000001n,0n],
        ['protocol-high-word',1n,1n,0x100000000n],
      ]) {
        const pair = Buffer.alloc(8);
        const outcome = attempt(() => libc.symbols.syscall(number, domain, type, protocol, pair));
        if (outcome.rc === 0) { libc.symbols.close(pair.readInt32LE(0)); libc.symbols.close(pair.readInt32LE(4)); }
        denied.push({name, ...outcome});
      }
      console.log(JSON.stringify({allowed, denied}));
      libc.close();
    `));
    expect(result.exitCode).toBe(0);
    const observed = JSON.parse(result.stdout);
    expect(observed.allowed).toHaveLength(4);
    for (const item of observed.allowed) {
      expect(item).toMatchObject({ written: 4, readCount: 4, value: "pair", shutdown: { rc: 0, errno: 0 } });
      for (const key of ["bind", "listen", "accept", "connect", "disconnect", "reconnect", "afterShutdown", "afterClose"]) {
        expect(item[key]).toEqual({ rc: -1, errno: 1 });
      }
      expect(item.sendAfterClose.rc).toBe(-1);
      if (ipcType === 5) {
        // Linux ignores sendto's destination on a connected seqpacket pair:
        // the byte reaches its original peer, never the host pathname listener.
        expect(item).toMatchObject({ sendto: { rc: 1 }, sentToPeer: 1, peerByte: "x" });
      } else {
        expect(item.sendto.rc).toBe(-1);
        expect(item.sentToPeer).toBe(-1);
      }
    }
    expect(observed.denied).toHaveLength(8);
    for (const item of observed.denied) expect(item).toMatchObject({ rc: -1, errno: 1 });
    // Query the owned listener directly, avoiding event-loop/timer assumptions.
    const accepted = host.symbols.accept4(fd, null, null, 0x800 | 0x80000);
    const errno = read.i32(host.symbols.__errno_location()!);
    if (accepted >= 0) host.symbols.close(accepted);
    expect(accepted).toBe(-1);
    expect(errno).toBe(11); // EAGAIN: no host connection reached the accept queue.
  } finally {
    if (fd >= 0) host.symbols.close(fd);
    host.close();
  }
});
