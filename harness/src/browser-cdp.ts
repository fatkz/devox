import { spawn, type ChildProcess } from "node:child_process";
import type { Readable, Writable } from "node:stream";

interface Reply { resolve(value: Record<string, unknown>): void; reject(error: Error): void; timer: NodeJS.Timeout }
export interface CdpEvent { method: string; params: Record<string, unknown>; sessionId?: string }

/** Worker-private transport. Never expose CDP methods or pipe descriptors to a tool.
 * Chromium's two NUL-framed debugging pipes are not TCP/WS listening sockets. */
export class BrowserPipe {
  readonly process: ChildProcess;
  private readonly input: Writable;
  private readonly pending = new Map<number, Reply>();
  private nextId = 0;
  private buffer = Buffer.alloc(0);
  private terminal?: Error;
  private diagnostic = "";
  onEvent?: (event: CdpEvent) => void;
  onFailure?: (error: Error) => void;

  constructor(executable: string, profile: string, privateHome: string, privateTemp: string, privateRuntime: string,
    private readonly timeoutMs: number, private readonly maxMessageBytes: number) {
    if (process.platform !== "linux") throw new Error("Contained Chromium requires Linux namespaces");
    this.process = spawn(executable, [
      "--headless=new", "--remote-debugging-pipe", `--user-data-dir=${profile}`,
      // Only the surrounding bwrap user/PID/filesystem/network namespaces admit
      // this launch. There is deliberately no host/no-isolation fallback.
      "--no-sandbox", "--no-zygote", "--disable-gpu", "--disable-dev-shm-usage",
      "--no-first-run", "--no-default-browser-check", "--no-startup-window",
      "--disable-background-networking", "--disable-component-update", "--disable-default-apps",
      "--disable-extensions", "--disable-sync", "--disable-breakpad", "--disable-crash-reporter", "--disable-crashpad-for-testing",
      "--disable-domain-reliability", "--disable-client-side-phishing-detection",
      "--disable-features=MediaRouter,OptimizationHints,AutofillServerCommunication,CertificateTransparencyComponentUpdater",
      "--metrics-recording-only", "--password-store=basic", "--use-mock-keychain",
      "--host-resolver-rules=MAP * ~NOTFOUND", "--proxy-server=direct://", "--proxy-bypass-list=*",
    ], { cwd: privateHome, env: { PATH: "/usr/bin:/bin", HOME: privateHome, TMPDIR: privateTemp,
      XDG_CONFIG_HOME: privateHome, XDG_CACHE_HOME: privateHome, XDG_RUNTIME_DIR: privateRuntime,
      LANG: "C.UTF-8" }, stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"] });
    this.input = this.process.stdio[3] as Writable;
    const output = this.process.stdio[4] as Readable;
    this.process.stderr!.on("data", (chunk: Buffer) => {
      if (this.diagnostic.length < 4096) this.diagnostic += chunk.toString("utf8").slice(0, 4096 - this.diagnostic.length);
    });
    this.process.once("error", error => this.fail(error));
    this.process.once("close", (code, signal) => this.fail(new Error(
      `Contained Chromium exited (${signal ?? code ?? "unknown"}); network sockets remain denied. ${this.diagnostic}`)));
    this.input.on("error", error => this.fail(error));
    output.on("error", error => this.fail(error));
    output.on("data", (chunk: Buffer) => {
      if (this.terminal) return;
      try {
        this.buffer = Buffer.concat([this.buffer, chunk]);
        let end: number;
        while ((end = this.buffer.indexOf(0)) >= 0) {
          if (end > this.maxMessageBytes) throw new Error("Chromium CDP message exceeds bound");
          const message = JSON.parse(this.buffer.subarray(0, end).toString("utf8"));
          this.buffer = this.buffer.subarray(end + 1);
          if (!message || typeof message !== "object" || Array.isArray(message)) throw new Error("Malformed Chromium CDP message");
          if (Number.isSafeInteger(message.id)) {
            const call = this.pending.get(message.id);
            if (!call) throw new Error("Unexpected Chromium CDP reply");
            this.pending.delete(message.id); clearTimeout(call.timer);
            if (message.error) call.reject(new Error(`Chromium ${message.error.code}: ${String(message.error.message).slice(0, 1024)}`));
            else if (message.result === undefined) call.resolve({});
            else if (message.result && typeof message.result === "object" && !Array.isArray(message.result)) call.resolve(message.result);
            else throw new Error("Malformed Chromium CDP result");
          } else if (typeof message.method === "string" && message.params && typeof message.params === "object" && !Array.isArray(message.params) &&
            (message.sessionId === undefined || typeof message.sessionId === "string")) this.onEvent?.(message);
          else throw new Error("Malformed Chromium CDP event");
        }
        if (this.buffer.length > this.maxMessageBytes) throw new Error("Chromium CDP message exceeds bound");
      } catch (error) { this.fail(error instanceof Error ? error : new Error(String(error))); }
    });
  }

  send(method: string, params: object = {}, sessionId?: string): Promise<Record<string, unknown>> {
    if (this.terminal) return Promise.reject(this.terminal);
    if (this.pending.size >= 128) return Promise.reject(new Error("Too many Chromium CDP calls"));
    const id = ++this.nextId;
    const line = JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }) + "\0";
    if (Buffer.byteLength(line) > this.maxMessageBytes) return Promise.reject(new Error("Chromium CDP command exceeds bound"));
    const result = Promise.withResolvers<Record<string, unknown>>();
    const timer = setTimeout(() => this.fail(new Error(`Contained Chromium ${method} timed out; strict IPC/network policy was not relaxed`)), this.timeoutMs);
    this.pending.set(id, { ...result, timer });
    this.input.write(line);
    return result.promise;
  }

  fail(error: Error): void {
    if (this.terminal) return;
    this.terminal = error;
    for (const call of this.pending.values()) { clearTimeout(call.timer); call.reject(error); }
    this.pending.clear();
    this.onFailure?.(error);
    this.process.kill("SIGKILL");
  }

  async close(): Promise<void> {
    if (this.process.exitCode !== null || this.process.signalCode !== null) return;
    const closed = Promise.withResolvers<void>();
    this.process.once("close", closed.resolve);
    this.fail(new Error("Contained Chromium closed"));
    await closed.promise;
  }
}
