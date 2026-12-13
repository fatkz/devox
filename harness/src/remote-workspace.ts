import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import {
  existsSync, lstatSync, mkdtempSync, realpathSync, rmdirSync, watch,
} from "node:fs";
import { dirname, join } from "node:path";
import type { SSHWorkerBackend } from "./chat-config";
import { directory, inside, ROOT, STATE } from "./paths";
import {
  HEADER_BYTES, METADATA_BYTES, MCP_MESSAGE_BYTES, OUTPUT_BYTES,
  WORKER_BOOTSTRAPS, WORKER_PREFIX, absoluteRuntimePath, boundedInteger,
  exactKeys, jsonObject, launchDigest, parseBrowserRuntimeLimits,
  parseIntegrationRuntimeMetadata, parseRegisteredMCPMetadata,
  parseRemoteLaunch, sameRegisteredServer,
  type IntegrationRuntimeMetadata, type MCPRemoteAuthority,
  type MCPRemoteWorkerOptions, type RuntimeControlRequest, type WorkerKind,
} from "./integration-runtime";
import type { IsolatedWorker, IsolatedWorkerOptions } from "./worker-isolation";

export interface RemoteProcess {
  child: ChildProcessWithoutNullStreams;
  /** Raw transport drain; deliberately does not reject. */
  exited: Promise<void>;
  /** Successful owner finalization, independent of raw transport close. */
  reaped: Promise<void>;
  cleanupError?: Error;
  stop(): void;
}

interface SocketIdentity {
  dev: number;
  ino: number;
}

export interface RemoteConnectionOptions {
  /** Reuse only an already authenticated, private project-owned control socket. */
  existingControlPath?: string;
}

function quote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function cleanSSHEnvironment(): NodeJS.ProcessEnv {
  return {
    PATH: "/usr/bin:/bin:/usr/sbin:/sbin",
    HOME: directory(join(STATE, "home")),
    LANG: "C",
    TERM: "xterm-256color",
  };
}

/**
 * Own an already-spawned transport process. Worker owners must exit cleanly;
 * request-only control services retain their existing response/status handling.
 */
export function ownRemoteProcess(
  child: ChildProcessWithoutNullStreams,
  requireSuccessfulExit = true,
): RemoteProcess {
  const exit = Promise.withResolvers<void>();
  const reap = Promise.withResolvers<void>();
  // Some consumers use only the raw process and connection-level cleanup.
  // Keep the original rejecting receipt available without an unhandled rejection.
  void reap.promise.catch(() => {});
  let stopped = false;
  let closed = false;
  let terminate: NodeJS.Timeout | undefined;
  let kill: NodeJS.Timeout | undefined;

  const remote: RemoteProcess = {
    child,
    exited: exit.promise,
    reaped: reap.promise,
    stop: () => {
      if (stopped || closed) return;
      stopped = true;
      try { child.stdin.end(); }
      catch (error) { remote.cleanupError ??= error instanceof Error ? error : new Error(String(error)); }
      terminate = setTimeout(() => {
        if (closed) return;
        remote.cleanupError ??= new Error(
          "Remote channel required forced termination; reap was not confirmed",
        );
        child.kill("SIGTERM");
      }, 5000);
      kill = setTimeout(() => {
        if (!closed) child.kill("SIGKILL");
      }, 7000);
    },
  };
  child.on("error", error => {
    remote.cleanupError ??= error;
    remote.stop();
  });
  child.stdin.on("error", () => remote.stop());
  child.once("close", (code, signal) => {
    closed = true;
    clearTimeout(terminate);
    clearTimeout(kill);
    if (requireSuccessfulExit && (code !== 0 || signal !== null)) {
      remote.cleanupError ??= new Error(
        `Remote worker owner exited (${signal ?? code ?? "unknown"}); reap was not confirmed`,
      );
    }
    if (remote.cleanupError) reap.reject(remote.cleanupError);
    else reap.resolve();
    exit.resolve();
  });
  return remote;
}

export class RemoteWorkspaceConnection {
  readonly backend: SSHWorkerBackend;
  private readonly controlPath: string;
  private readonly controlDirectory?: string;
  private readonly ownsMaster: boolean;
  private readonly children = new Set<RemoteProcess>();
  private readonly cleanupErrors: Error[] = [];
  private masterIdentity?: SocketIdentity;
  private directoryIdentity?: SocketIdentity;
  private closePromise?: Promise<void>;
  private closed = false;
  private guestWorkspace?: string;
  private metadata?: IntegrationRuntimeMetadata;

  constructor(backend: SSHWorkerBackend, options: RemoteConnectionOptions = {}) {
    this.backend = Object.freeze({ ...backend });
    if (!/^[a-z_][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$/.test(backend.destination) ||
        !Number.isSafeInteger(backend.port) || backend.port < 1 || backend.port > 65535) {
      throw new Error("Invalid pinned SSH backend");
    }
    absoluteRuntimePath(backend.projectRoot, "remote project root");
    absoluteRuntimePath(backend.workspace, "remote physical workspace");
    absoluteRuntimePath(backend.bun, "remote Bun executable");
    if (!backend.workspace.startsWith(`${backend.projectRoot}/harness/workspaces/`)) {
      throw new Error("Remote workspace is outside the deployment");
    }

    const known = lstatSync(inside(backend.knownHosts));
    if (!known.isFile() || known.isSymbolicLink() ||
        known.uid !== process.getuid?.() || (known.mode & 0o022) !== 0) {
      throw new Error("Enroll an operator-protected verified VM host-key file");
    }
    const base = directory(join(STATE, "interactive/ssh"));
    const baseStat = lstatSync(base);
    if (baseStat.uid !== process.getuid?.() || (baseStat.mode & 0o077) !== 0) {
      throw new Error("SSH state directory must be private to this operator");
    }

    this.ownsMaster = !options.existingControlPath;
    if (options.existingControlPath) {
      this.controlPath = inside(options.existingControlPath);
      if (!this.controlPath.startsWith(`${base}/`)) {
        throw new Error("SSH control socket is outside private SSH state");
      }
      const parent = lstatSync(dirname(this.controlPath));
      if (!parent.isDirectory() || parent.uid !== process.getuid?.() ||
          (parent.mode & 0o077) !== 0) {
        throw new Error("SSH control socket directory is not private");
      }
      const socket = lstatSync(this.controlPath);
      if (!socket.isSocket() || socket.uid !== process.getuid?.()) {
        throw new Error("SSH control socket is not owned by this operator");
      }
      this.masterIdentity = { dev: socket.dev, ino: socket.ino };
    } else {
      this.controlDirectory = mkdtempSync(join(base, "mux-"));
      this.controlPath = join(this.controlDirectory, "control");
      const stat = lstatSync(this.controlDirectory);
      this.directoryIdentity = { dev: stat.dev, ino: stat.ino };
    }

    if (Buffer.byteLength(this.controlPath) > 100) {
      if (this.controlDirectory) rmdirSync(this.controlDirectory);
      throw new Error("Private SSH control socket path is too long");
    }
    if (!this.ownsMaster) return;

    try {
      if (!process.stdin.isTTY) {
        throw new Error(
          "Initial VM authentication requires a real terminal or an existing private control socket",
        );
      }
      const result = spawnSync("/usr/bin/ssh", [
        ...this.arguments(), "-o", "ControlMaster=yes", "-o", "ControlPersist=60",
        this.backend.destination, "/usr/bin/true",
      ], {
        env: cleanSSHEnvironment(),
        stdio: "inherit",
        timeout: 120_000,
      });
      if (result.error || result.status !== 0) {
        throw new Error("Private VM authentication failed");
      }
      const socket = lstatSync(this.controlPath);
      if (!socket.isSocket() || socket.uid !== process.getuid?.()) {
        throw new Error("Private SSH master did not create its owned socket");
      }
      this.masterIdentity = { dev: socket.dev, ino: socket.ino };
    } catch (error) {
      const failures: unknown[] = [error];
      if (existsSync(this.controlPath)) {
        const result = spawnSync("/usr/bin/ssh", [
          ...this.arguments(), "-O", "exit", this.backend.destination,
        ], { env: cleanSSHEnvironment(), stdio: "ignore", timeout: 10_000 });
        if (result.error || result.status !== 0) {
          failures.push(new Error("Failed authentication left an unconfirmed private SSH master"));
        }
      }
      if (this.controlDirectory) {
        try { rmdirSync(this.controlDirectory); }
        catch (cleanupError) { failures.push(cleanupError); }
      }
      if (failures.length > 1) throw new AggregateError(failures, "Private SSH startup cleanup failed");
      throw error;
    }
  }

  private arguments(): string[] {
    return [
      "-F", "/dev/null", "-T", "-p", String(this.backend.port),
      "-o", "StrictHostKeyChecking=yes",
      "-o", `UserKnownHostsFile=${inside(this.backend.knownHosts)}`,
      "-o", "GlobalKnownHostsFile=/dev/null",
      "-o", `ControlPath=${this.controlPath}`,
      "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
      "-o", "IdentityAgent=none", "-o", "IdentityFile=none", "-o", "IdentitiesOnly=yes",
      "-o", "PreferredAuthentications=password,keyboard-interactive",
      "-o", "NumberOfPasswordPrompts=1",
      "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
      "-o", "ConnectTimeout=10",
    ];
  }

  private assertMaster(): void {
    inside(this.controlPath);
    const stat = lstatSync(this.controlPath);
    if (!stat.isSocket() || stat.uid !== process.getuid?.() ||
        stat.dev !== this.masterIdentity?.dev || stat.ino !== this.masterIdentity?.ino) {
      throw new Error("Private SSH control socket ownership changed");
    }
  }

  private bindWorkspace(value: string): string {
    const guest = absoluteRuntimePath(value, "logical workspace");
    if (this.guestWorkspace && this.guestWorkspace !== guest) {
      throw new Error("An SSH connection cannot change its logical workspace");
    }
    this.guestWorkspace = guest;
    return guest;
  }

  private open(
    entry: "remote-workspace-host.ts" | "integration-runtime-host.ts" | "model-ledger-host.ts",
  ): RemoteProcess {
    if (this.closed) throw new Error("The private VM connection is closed");
    if (this.children.size >= 32) throw new Error("Too many private VM channels");
    this.assertMaster();

    const script = `${this.backend.projectRoot}/harness/src/${entry}`;
    const command = [
      "/usr/bin/env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
      this.backend.bun, ...WORKER_PREFIX, script,
    ].map(quote).join(" ");
    const child = spawn("/usr/bin/ssh", [
      ...this.arguments(), "-o", "ControlMaster=no", "-o", "BatchMode=yes",
      this.backend.destination, command,
    ], { env: cleanSSHEnvironment(), stdio: ["pipe", "pipe", "pipe"] });
    const remote = ownRemoteProcess(child, entry === "remote-workspace-host.ts");
    this.children.add(remote);
    child.once("close", () => {
      this.children.delete(remote);
      if (remote.cleanupError) this.cleanupErrors.push(remote.cleanupError);
    });
    return remote;
  }

  private spawnKind(
    kind: WorkerKind,
    options: IsolatedWorkerOptions,
    registration?: { serverName: string; digest: string; maxMessageBytes: number },
  ): IsolatedWorker {
    if (options.executable !== realpathSync(process.execPath) ||
        options.args.length !== 5 ||
        JSON.stringify(options.args.slice(0, 3)) !== JSON.stringify(WORKER_PREFIX) ||
        options.args[3] !== realpathSync(join(ROOT, "harness/src", WORKER_BOOTSTRAPS[kind])) ||
        options.env && Object.keys(options.env).length !== 0) {
      throw new Error("Remote launch does not match an admitted fixed worker");
    }
    if (options.signal?.aborted) {
      throw new DOMException("Worker cancelled before launch", "AbortError");
    }
    if (kind === "lsp" && !this.metadata) {
      throw new Error("Fetch Linux integration metadata before creating LSP");
    }
    if (kind === "mcp" && !registration) {
      throw new Error("MCP requires registered remote authority");
    }

    const browser = kind === "browser"
      ? parseBrowserRuntimeLimits(JSON.parse(options.args[4]!))
      : undefined;
    const maximum = browser?.maxMessageBytes ??
      (registration
        ? boundedInteger(registration.maxMessageBytes, 1024, MCP_MESSAGE_BYTES, "MCP message bound")
        : boundedInteger(Number(options.args[4]), 1024, MCP_MESSAGE_BYTES, "worker message bound"));
    const guestWorkspace = this.bindWorkspace(options.guestWorkspace ?? options.workspace);
    const launch = parseRemoteLaunch({
      schemaVersion: 2,
      kind,
      projectRoot: this.backend.projectRoot,
      workspace: this.backend.workspace,
      guestWorkspace,
      workspaceAccess: browser ? "read-only" : options.workspaceAccess === undefined ? "read-write" : options.workspaceAccess,
      maxMessageBytes: maximum,
      timeoutMs: options.timeoutMs ?? 86_400_000,
      maxOutputBytes: options.maxOutputBytes ?? OUTPUT_BYTES,
      ...(browser ? { limits: browser } : {}),
      ...(registration
        ? { serverName: registration.serverName, digest: registration.digest }
        : {}),
    }, this.backend.projectRoot);

    const line = JSON.stringify(launch) + "\n";
    if (Buffer.byteLength(line) > HEADER_BYTES) {
      throw new Error("Remote worker launch header exceeds its bound");
    }
    const remote = this.open("remote-workspace-host.ts");
    const abort = (): void => remote.stop();
    options.signal?.addEventListener("abort", abort, { once: true });
    remote.child.once("close", () => options.signal?.removeEventListener("abort", abort));
    remote.child.stdin.write(line);
    if (options.signal?.aborted) abort();
    return {
      process: remote.child,
      isolation: "linux-bwrap",
      dispose: remote.stop,
      reaped: remote.reaped,
    };
  }

  spawnWorkspace = (options: IsolatedWorkerOptions): IsolatedWorker =>
    this.spawnKind("workspace", options);

  spawnBrowser = (options: IsolatedWorkerOptions): IsolatedWorker =>
    this.spawnKind("browser", options);

  spawnLsp = (options: IsolatedWorkerOptions): IsolatedWorker =>
    this.spawnKind("lsp", options);

  private async control(
    request: RuntimeControlRequest,
    signal?: AbortSignal,
  ): Promise<unknown> {
    if (signal?.aborted) throw signal.reason;
    const remote = this.open("integration-runtime-host.ts");
    const completion = Promise.withResolvers<unknown>();
    let buffer = Buffer.alloc(0);
    let diagnostic = "";
    let response: Record<string, unknown> | undefined;
    let terminal: Error | undefined;

    const fail = (error: Error): void => {
      if (terminal) return;
      terminal = error;
      completion.reject(error);
      remote.stop();
    };
    const abort = (): void => fail(
      signal?.reason instanceof Error
        ? signal.reason
        : new DOMException("Runtime request cancelled", "AbortError"),
    );
    const timer = setTimeout(
      () => fail(new Error("Linux integration metadata request timed out")),
      30_000,
    );
    remote.child.stderr.on("data", (chunk: Buffer) => {
      if (diagnostic.length < 4096) {
        diagnostic += chunk.toString("utf8").slice(0, 4096 - diagnostic.length);
      }
    });
    remote.child.stdout.on("data", (chunk: Buffer) => {
      if (terminal) return;
      try {
        if (response) throw new Error("Unexpected extra runtime metadata output");
        buffer = Buffer.concat([buffer, chunk]);
        if (buffer.length > METADATA_BYTES) throw new Error("Runtime metadata exceeds its byte bound");
        const newline = buffer.indexOf(10);
        if (newline < 0) return;
        if (newline !== buffer.length - 1) throw new Error("Runtime metadata returned multiple frames");
        response = jsonObject(
          JSON.parse(buffer.subarray(0, newline).toString("utf8")),
          "runtime response",
        );
        if (response.schemaVersion !== 1 || typeof response.ok !== "boolean") {
          throw new Error("Invalid runtime metadata response");
        }
        exactKeys(
          response,
          response.ok
            ? ["schemaVersion", "ok", "value"]
            : ["schemaVersion", "ok", "error"],
          "runtime response",
        );
        buffer = Buffer.alloc(0);
      } catch (error) {
        fail(error instanceof Error ? error : new Error("Invalid runtime metadata"));
      }
    });
    remote.child.once("error", fail);
    remote.child.stdin.once("error", fail);
    remote.child.once("close", (code, exitSignal) => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
      if (terminal) return;
      if (!response || buffer.length) {
        fail(new Error(`Truncated runtime metadata${diagnostic ? `: ${diagnostic}` : ""}`));
      } else if (response.ok !== true) {
        fail(new Error(
          typeof response.error === "string"
            ? response.error
            : "Linux runtime prerequisite failed",
        ));
      } else if (code !== 0 || exitSignal) {
        fail(new Error("Runtime metadata service did not close successfully"));
      } else {
        completion.resolve(response.value);
      }
    });
    signal?.addEventListener("abort", abort, { once: true });
    const line = JSON.stringify(request) + "\n";
    if (Buffer.byteLength(line) > HEADER_BYTES) {
      fail(new Error("Runtime control request exceeds its bound"));
    } else {
      remote.child.stdin.end(line);
    }
    if (signal?.aborted) abort();
    return completion.promise;
  }

  async integrationMetadata(
    logicalWorkspace: string,
    signal?: AbortSignal,
  ): Promise<IntegrationRuntimeMetadata> {
    const expected = {
      projectRoot: this.backend.projectRoot,
      workspace: this.backend.workspace,
      guestWorkspace: this.bindWorkspace(logicalWorkspace),
    };
    const value = await this.control({
      schemaVersion: 1, op: "metadata", ...expected,
    }, signal);
    this.metadata = parseIntegrationRuntimeMetadata(value, expected);
    return JSON.parse(JSON.stringify(this.metadata));
  }

  readonly remoteAuthority: MCPRemoteAuthority = {
    fingerprint: async server => {
      const known = this.metadata?.mcpServers.find(entry => entry.server.name === server.name);
      if (!known || !sameRegisteredServer(server, known.server)) {
        throw new Error("MCP launch is not the fetched private Linux registration");
      }
      const value = await this.control({
        schemaVersion: 1,
        op: "fingerprint",
        projectRoot: this.backend.projectRoot,
        workspace: this.backend.workspace,
        guestWorkspace: this.guestWorkspace!,
        serverName: server.name,
      });
      const current = parseRegisteredMCPMetadata(value);
      if (!sameRegisteredServer(server, current.server)) {
        throw new Error("Private MCP registration changed; refresh Linux runtime metadata");
      }
      return current.commandDigest;
    },
    spawn: (server, digest, workerOptions: MCPRemoteWorkerOptions) => {
      const known = this.metadata?.mcpServers.find(entry => entry.server.name === server.name);
      if (!known || !sameRegisteredServer(server, known.server)) {
        throw new Error("Unregistered remote MCP launch");
      }
      launchDigest(digest);
      return this.spawnKind("mcp", workerOptions, {
        serverName: server.name,
        digest,
        maxMessageBytes: workerOptions.maxMessageBytes,
      });
    },
  };

  openLedger(): { process: ChildProcessWithoutNullStreams; close(): void } {
    const remote = this.open("model-ledger-host.ts");
    return { process: remote.child, close: remote.stop };
  }

  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closed = true;
    this.closePromise = (async () => {
      const errors: unknown[] = [];
      const children = [...this.children];
      for (const child of children) child.stop();
      const deadline = Promise.withResolvers<never>();
      const timer = setTimeout(
        () => deadline.reject(new Error("Private VM channels did not close")),
        10_000,
      );
      try {
        await Promise.race([
          Promise.all(children.map(child => child.exited)),
          deadline.promise,
        ]);
      } catch (error) {
        errors.push(error);
      } finally {
        clearTimeout(timer);
        // Master cleanup is attempted even when child-channel cleanup fails.
        if (this.ownsMaster && existsSync(this.controlPath)) {
          try {
            this.assertMaster();
            const removed = Promise.withResolvers<void>();
            const watcher = watch(dirname(this.controlPath), () => {
              if (!existsSync(this.controlPath)) removed.resolve();
            });
            let removalTimer: ReturnType<typeof setTimeout> | undefined;
            watcher.once("error", removed.reject);
            try {
              const result = spawnSync("/usr/bin/ssh", [
                ...this.arguments(), "-O", "exit", this.backend.destination,
              ], { env: cleanSSHEnvironment(), stdio: "ignore", timeout: 10_000 });
              if (result.error || result.status !== 0) {
                throw new Error("Private SSH master cleanup failed");
              }
              if (!existsSync(this.controlPath)) removed.resolve();
              else removalTimer = setTimeout(() => {
                if (!existsSync(this.controlPath)) removed.resolve();
                else removed.reject(new Error("Private SSH master socket removal was not confirmed"));
              }, 3000);
              await removed.promise;
            } finally {
              clearTimeout(removalTimer);
              watcher.close();
            }
          } catch (error) {
            errors.push(error);
          }
        }
        if (this.controlDirectory) {
          try {
            const stat = lstatSync(this.controlDirectory);
            if (!stat.isDirectory() || stat.dev !== this.directoryIdentity?.dev ||
                stat.ino !== this.directoryIdentity?.ino) {
              throw new Error("Private SSH directory ownership changed");
            }
            rmdirSync(this.controlDirectory);
          } catch (error) {
            errors.push(error);
          }
        }
      }
      errors.push(...this.cleanupErrors);
      if (errors.length) throw new AggregateError(errors, "Private SSH cleanup failed");
    })();
    return this.closePromise;
  }
}
