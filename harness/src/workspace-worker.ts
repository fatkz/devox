import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { spawn, type ChildProcess } from "node:child_process";
import { parseVideoSelector, type VideoMetadata } from "@oh-my-pi/pi-coding-agent/utils/video";
import type { WorkspaceVideoRequest, WorkspaceVideoResult } from "./workspace-video";
import { constants, mkdirSync } from "node:fs";
import * as fs from "node:fs/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import {
  Settings,
  withActiveSettings,
} from "@oh-my-pi/pi-coding-agent/config/settings";
import {
  AsyncJobManager,
  type AsyncJob,
  type AsyncJobDetails,
  type AsyncJobRegisterOptions,
  type AsyncJobRunResult,
} from "@oh-my-pi/pi-coding-agent/async/job-manager";
import {
  BUILTIN_TOOLS,
  ReadTool,
  type Tool,
  type ToolSession,
} from "@oh-my-pi/pi-coding-agent/tools";
import {
  executeBash,
  releaseShellSessions,
  withBashResultObserver,
  type BashResult,
} from "@oh-my-pi/pi-coding-agent/exec/bash-executor";
import {
  executePython,
  disposeKernelSessionsByOwner,
} from "@oh-my-pi/pi-coding-agent/eval/py/executor";
import {
  namespaceSessionId as pythonSessionId,
} from "@oh-my-pi/pi-coding-agent/eval/py/index";
import {
  createContainedServiceClient,
  type ContainedServiceEvent,
} from "@oh-my-pi/pi-coding-agent/launch/broker";
import {
  serviceStatus,
  type ContainedServiceClient,
} from "@oh-my-pi/pi-coding-agent/launch/services";
import { InternalUrlRouter } from "@oh-my-pi/pi-coding-agent/internal-urls/router";
import type {
  WorkspaceConfiguration,
  WorkspaceJobEvent,
} from "./workspace-scope";

// The import above is type-only. No additional harness source is mounted.
const names = ["read", "glob", "grep", "edit", "write", "bash"] as const;
const maxMessageBytes = Number(process.argv[2]);
if (!Number.isSafeInteger(maxMessageBytes) || maxMessageBytes < 1024) {
  throw new Error("Invalid IPC message bound");
}

type WireRecord = Record<string, unknown>;
interface ActiveCall {
  controller: AbortController;
  type: string;
}
interface NativeJobRunContext {
  jobId: string;
  signal: AbortSignal;
  reportProgress(text: string, details?: AsyncJobDetails): Promise<void>;
  markRunning(): void;
}

const sourceRoot = await fs.realpath(process.cwd());
const artifacts = join(process.env.TMPDIR!, "tool-artifacts");
mkdirSync(join(artifacts, "local"), { recursive: true, mode: 0o700 });

const kernelOwnerId = `workspace-python:${randomUUID()}`;
const calls = new Map<string, ActiveCall>();
const disposal = new Set<() => void>();
const tools = new Map<string, Tool>();
const nativeResults = new WeakMap<AsyncJob, Readonly<BashResult>>();
const terminalPublished = new WeakSet<AsyncJob>();
const serviceIds = new Set<string>();

let configuration: WorkspaceConfiguration | undefined;
let serviceClient: ContainedServiceClient | undefined;
let initialized = false;
let stopping = false;
let maxExecutionMs = 120_000;
let interpreter = "/usr/bin/python3";
let adoptedSession: string | undefined;
let nextArtifact = 0;
let nextJob = 0;
let sequence = 0;
let pythonQueued = 0;
let pythonTail = Promise.resolve();
let serviceTail = Promise.resolve();
let output = Promise.resolve();
let queuedOutputBytes = 0;
const MEDIA_INPUT_BYTES = 128 * 1024 * 1024;
const MEDIA_PREVIEW_BYTES = 4 * 1024 * 1024;
const MEDIA_THUMB_BYTES = 512 * 1024;
const MEDIA_OPERATION_MS = 45000;
const MEDIA_FRAME_LIMIT = 120000;
const MEDIA_PIXEL_LIMIT = 24000000;
const mediaChildren = new Set<ChildProcess>();
let mediaTail: Promise<void> = Promise.resolve();
let mediaPassthrough: readonly string[] | undefined;

function record(value: unknown): value is WireRecord {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function fatal(error: unknown): never {
  process.stderr.write(
    `Workspace worker failure: ${
      error instanceof Error ? error.message : String(error)
    }\n`,
  );
  process.exit(1);
}

function send(message: unknown): void {
  const line = JSON.stringify(message) + "\n";
  const bytes = Buffer.byteLength(line);
  if (
    bytes > maxMessageBytes ||
    queuedOutputBytes + bytes > maxMessageBytes * 2
  ) {
    throw new Error("Workspace IPC output exceeds its bound");
  }
  queuedOutputBytes += bytes;
  output = output.then(async () => {
    try {
      if (!process.stdout.write(line)) await once(process.stdout, "drain");
    } finally {
      queuedOutputBytes -= bytes;
    }
  });
  void output.catch(fatal);
}

function validSessionId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 256 &&
    !/[\x00-\x20\x7f/\\]/.test(value)
  );
}

function boundedTimeout(value: unknown): number {
  const timeout = value === undefined ? maxExecutionMs : value;
  if (
    typeof timeout !== "number" ||
    !Number.isSafeInteger(timeout) ||
    timeout <= 0 ||
    timeout > maxExecutionMs
  ) {
    throw new Error("Execution timeout exceeds the host ceiling");
  }
  return timeout;
}

function bareSettings(): Settings {
  return Settings.isolated({
    "edit.mode": "hashline",
    "launch.enabled": false,
    "async.enabled": true,
    "async.widgets": false,
    "tools.maxTimeout": Math.ceil(maxExecutionMs / 1000),
  });
}

function publishJob(
  job: AsyncJob,
  phase: WorkspaceJobEvent["phase"],
): void {
  if (!configuration) return;
  if (job.ownerId !== configuration.identity.ownerId) {
    throw new Error("Native job owner mismatch");
  }
  if (phase === "terminal") {
    if (terminalPublished.has(job)) return;
    terminalPublished.add(job);
  }
  send({
    type: "workspace-job",
    sequence: ++sequence,
    identity: configuration.identity,
    id: job.id,
    phase,
    label: job.label,
    foreground: job.foreground === true,
    status: job.status,
    text: job.errorText ?? job.resultText ?? job.progressText ?? "",
    details: job.latestDetails,
    nativeResult:
      phase === "terminal" ? nativeResults.get(job) : undefined,
  } satisfies WorkspaceJobEvent);
}

class WorkspaceNativeJobs extends AsyncJobManager {
  override register(
    type: "bash" | "task" | "eval",
    label: string,
    run: (context: NativeJobRunContext) => Promise<string | AsyncJobRunResult>,
    options?: AsyncJobRegisterOptions,
  ): string {
    const preferred = configuration
      ? `ws_${configuration.identity.generation}_${++nextJob}`
      : options?.id;
    let actualId = "";
    let registered = false;

    actualId = super.register(
      type,
      label,
      context => withBashResultObserver(result => {
        const job = this.getJob(context.jobId);
        if (!job) throw new Error("Native executor result lost its owning job");
        nativeResults.set(job, result);
      }, () => run(context)),
      {
        ...options,
        id: preferred,
        ownerId: configuration?.identity.ownerId ?? options?.ownerId,
        onProgress: async (text, details) => {
          await options?.onProgress?.(text, details);
          const job = this.getJob(actualId);
          if (registered && job) {
            try { publishJob(job, "progress"); }
            catch (error) { fatal(error); }
          }
        },
      },
    );

    if (preferred && actualId !== preferred) {
      throw new Error("Native workspace job ID collision");
    }
    registered = true;
    const job = this.getJob(actualId)!;
    publishJob(job, "registered");
    void job.promise.then(
      () => publishJob(job, "terminal"),
    ).catch(fatal);
    return actualId;
  }

  override backgroundJob(id: string): boolean {
    const promoted = super.backgroundJob(id);
    const job = this.getJob(id);
    if (promoted && job) publishJob(job, "progress");
    return promoted;
  }

  override releaseForegroundJob(id: string): void {
    const job = this.getJob(id);
    if (job) publishJob(job, "release");
    super.releaseForegroundJob(id);
  }
}

let jobs = new WorkspaceNativeJobs({
  onJobComplete: (jobId, text) => {
    send({ type: "background", jobId, text });
  },
});

const session: ToolSession = {
  cwd: sourceRoot,
  hasUI: false,
  hasEditTool: true,
  enableLsp: false,
  enableMCP: false,
  enableIrc: false,
  restrictToolNames: true,
  skipPythonPreflight: true,
  skills: [],
  rules: [],
  activeRules: [],
  contextFiles: [],
  settings: bareSettings(),
  getSessionFile: () => null,
  getSessionId: () => configuration?.identity.sessionId ?? null,
  getAgentId: () => configuration?.identity.ownerId ?? null,
  getSessionSpawns: () => "",
  getArtifactsDir: () => artifacts,
  localProtocolOptions: {
    getArtifactsDir: () => artifacts,
    getSessionId: () => configuration?.identity.sessionId ?? null,
  },
  allocateOutputArtifact: async toolType => {
    const id = configuration
      ? `${configuration.artifactPrefix}${++nextArtifact}`
      : String(++nextArtifact);
    return {
      id,
      path: join(
        artifacts,
        `${id}.${toolType.replace(/[^a-zA-Z0-9_-]/g, "_")}.log`,
      ),
    };
  },
  asyncJobManager: jobs,
  isToolActive: name =>
    names.some(candidate => candidate === name) ||
    name === "wait" && configuration !== undefined,
  registerDisposeCallback: callback => {
    disposal.add(callback);
    return () => { disposal.delete(callback); };
  },
  isDisposed: () => stopping,
};

async function buildTools(): Promise<void> {
  tools.clear();
  for (const name of names) {
    const tool = name === "read"
      ? new ReadTool(session, async () => {
          throw new Error(
            "Model-assisted reads are unavailable in the workspace executor",
          );
        })
      : await BUILTIN_TOOLS[name](session);
    if (!tool) throw new Error(`Native workspace tool unavailable: ${name}`);
    tools.set(name, tool);
  }
}

function publishService(event: ContainedServiceEvent): void {
  if (!configuration) throw new Error("Service runtime has no native owner");
  const daemon = event.daemon;
  if (daemon.owner !== configuration.identity.sessionId) {
    throw new Error("Foreign native service event");
  }
  const id =
    `ws_${configuration.identity.generation}_svc_${daemon.id}`;
  const first = !serviceIds.has(id);
  serviceIds.add(id);
  const terminal = event.phase === "settled";
  const failed =
    daemon.state === "failed" ||
    daemon.exitCode === undefined ||
    daemon.exitCode !== 0;
  const status = terminal
    ? failed ? "failed" : "completed"
    : "running";
  const text =
    `${serviceStatus(daemon)}${event.output ? `\n${event.output}` : ""}` +
    (terminal && daemon.exitCode === undefined
      ? "\nService ended without a confirmed exit status."
      : "");

  send({
    type: "workspace-job",
    sequence: ++sequence,
    identity: configuration.identity,
    id,
    phase: first ? "registered" : terminal ? "terminal" : "progress",
    label: `service ${daemon.name}`,
    foreground: false,
    status,
    text,
    details: { output: event.output },
    service: daemon,
  } satisfies WorkspaceJobEvent);

  if (first && terminal) {
    send({
      type: "workspace-job",
      sequence: ++sequence,
      identity: configuration.identity,
      id,
      phase: "terminal",
      label: `service ${daemon.name}`,
      foreground: false,
      status,
      text,
      details: { output: event.output },
      service: daemon,
    } satisfies WorkspaceJobEvent);
  }
}

async function adoptPythonSession(
  sessionId: string,
  signal: AbortSignal,
): Promise<void> {
  if (!validSessionId(sessionId)) {
    throw new Error("An actual native chat/session ID is required");
  }
  signal.throwIfAborted();
  if (adoptedSession === sessionId) return;
  if (pythonQueued !== 0) {
    throw new Error("Cancel active Python execution before adopting another chat");
  }

  // Public SDK owner disposal waits for confirmed native kernel shutdown.
  // On failure the host receives an error; it does not start another backend.
  await disposeKernelSessionsByOwner(kernelOwnerId);
  signal.throwIfAborted();
  if (adoptedSession) {
    releaseShellSessions(`workspace-user-bash:${adoptedSession}`);
  }
  adoptedSession = sessionId;
}

async function configure(
  value: unknown,
  signal: AbortSignal,
): Promise<void> {
  if (!record(value) || !record(value.identity) || !record(value.ceilings)) {
    throw new Error("Invalid native workspace configuration");
  }
  if (configuration) throw new Error("Workspace native owner already configured");
  if (
    !validSessionId(value.identity.ownerId) ||
    !validSessionId(value.identity.sessionId) ||
    !validSessionId(value.identity.rootId) ||
    typeof value.identity.generation !== "string" ||
    !/^[a-f0-9]{32}$/.test(value.identity.generation) ||
    typeof value.artifactPrefix !== "string" ||
    !/^\d{40,}$/.test(value.artifactPrefix)
  ) {
    throw new Error("Invalid native workspace identity");
  }
  for (const key of ["maxJobs", "maxTimeoutSeconds", "maxReadySeconds"]) {
    const number = value.ceilings[key];
    if (!Number.isSafeInteger(number) || Number(number) <= 0) {
      throw new Error("Invalid native workspace ceiling");
    }
  }
  if (jobs.getRunningJobs().length || pythonQueued) {
    throw new Error("Attach the native owner before starting background work");
  }

  await adoptPythonSession(value.identity.sessionId, signal);
  await jobs.dispose({ timeoutMs: 1000 });

  configuration = value as unknown as WorkspaceConfiguration;
  jobs = new WorkspaceNativeJobs({
    maxRunningJobs: configuration.ceilings.maxJobs,
  });
  jobs.registerDeliverySink(
    configuration.identity.ownerId,
    async id => {
      const job = jobs.getJob(id);
      if (!job) throw new Error("Native delivery lost its job row");
      await job.promise;
      await output;
    },
  );
  session.asyncJobManager = jobs;
  session.settings = Settings.isolated({
    "edit.mode": "hashline",
    "async.enabled": true,
    "async.maxJobs": configuration.ceilings.maxJobs,
    "async.widgets": false,
    "launch.enabled": true,
    "tools.maxTimeout": Math.min(
      configuration.ceilings.maxTimeoutSeconds,
      Math.ceil(maxExecutionMs / 1000),
    ),
    "bash.autoBackground.enabled": true,
    "memory.backend": "local",
  });
  serviceClient = createContainedServiceClient({
    projectDir: sourceRoot,
    runtimeDir: join(process.env.TMPDIR!, "services"),
    // Native services are session-owned; AsyncJobManager rows are agent-owned.
    ownerId: configuration.identity.sessionId,
    onEvent: event => {
      try { publishService(event); }
      catch (error) { fatal(error); }
    },
    onError: fatal,
  });
  session.serviceClient = serviceClient;
  await buildTools();
}

function sourceInside(root: string, target: string): boolean {
  const rel = relative(root, target);
  return (
    rel === "" ||
    rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)
  );
}

function sourcePath(input: string): string {
  if (
    typeof input !== "string" ||
    input.length > 8192 ||
    /[\x00-\x1f\x7f\\]/.test(input) ||
    input.includes("://")
  ) {
    throw new Error("Invalid contained source path");
  }
  const target = resolve(sourceRoot, input);
  if (!sourceInside(sourceRoot, target)) {
    throw new Error("Source path is outside the declared workspace");
  }
  const parts = relative(sourceRoot, target).split(sep).filter(Boolean);
  if (
    parts.some(part =>
      /^(?:\.ssh|\.aws|\.azure|\.gnupg|\.git|\.state)$/i.test(part),
    ) ||
    parts.some(part =>
      /^(?:\.env(?:\..*)?|auth\.(?:db|json)|credentials(?:\..*)?|id_(?:rsa|ed25519|ecdsa)(?:\.pub)?)$/i.test(part),
    ) ||
    /\.(?:pem|key|p12|pfx|sqlite|sqlite3|db)$/i.test(parts.at(-1) ?? "")
  ) {
    throw new Error("Credential, database or private-state source denied");
  }
  return target;
}

async function openContainedSource(input: string, directory: boolean) {
  const target = sourcePath(input);
  const handle = await fs.open(
    target,
    constants.O_RDONLY |
      constants.O_NOFOLLOW |
      constants.O_NONBLOCK |
      (directory ? constants.O_DIRECTORY : 0),
  );
  try {
    // Content is read only through this descriptor. Parent symlinks cannot
    // turn a checked name into a later open of another file.
    const canonical = await fs.realpath(`/proc/self/fd/${handle.fd}`);
    if (!sourceInside(sourceRoot, canonical)) {
      throw new Error("Source descriptor escaped the declared workspace");
    }
    sourcePath(canonical);
    const before = await handle.stat();
    if (directory ? !before.isDirectory() : !before.isFile()) {
      const error = new Error(directory ? "Expected source directory" : "Expected regular source file") as Error & { code?: string };
      if (!directory && before.isDirectory()) error.code = "EISDIR";
      throw error;
    }
    if (!directory && before.nlink !== 1) {
      throw new Error("Hard-linked source files are not admitted");
    }
    return { handle, canonical, before };
  } catch (error) {
    await handle.close();
    throw error;
  }
}

async function readSource(
  path: string,
  maxBytes: number,
  signal: AbortSignal,
) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 4 * 1024 * 1024) {
    throw new Error("Invalid source byte bound");
  }
  const { handle, canonical, before } =
    await openContainedSource(path, false);
  try {
    signal.throwIfAborted();
    if (before.size > maxBytes) {
      throw new Error("Source file exceeds its byte bound");
    }
    const bytes = Buffer.allocUnsafe(maxBytes + 1);
    let length = 0;
    while (length < bytes.length) {
      signal.throwIfAborted();
      const result = await handle.read(
        bytes,
        length,
        bytes.length - length,
        length,
      );
      if (result.bytesRead === 0) break;
      length += result.bytesRead;
    }
    if (length > maxBytes) {
      throw new Error("Source file grew beyond its byte bound");
    }
    const after = await handle.stat();
    if (
      length !== before.size ||
      after.size !== before.size ||
      after.mtimeMs !== before.mtimeMs ||
      after.ctimeMs !== before.ctimeMs ||
      after.nlink !== 1
    ) {
      throw new Error("Source file changed during retrieval");
    }
    const data = bytes.subarray(0, length);
    return {
      kind: "file",
      path: relative(sourceRoot, canonical).split(sep).join("/"),
      bytes: length,
      sha256: createHash("sha256").update(data).digest("hex"),
      data: data.toString("base64"),
    };
  } finally {
    await handle.close();
  }
}

async function listSource(
  path: string,
  maxEntries: number,
  signal: AbortSignal,
) {
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 512) {
    throw new Error("Invalid source entry bound");
  }
  const { handle, canonical, before } =
    await openContainedSource(path, true);
  try {
    signal.throwIfAborted();
    const directory = await fs.opendir(`/proc/self/fd/${handle.fd}`);
    const entries: Array<{ name: string; directory: boolean }> = [];
    let scanned = 0;
    for await (const entry of directory) {
      signal.throwIfAborted();
      if (++scanned > maxEntries) {
        throw new Error("Source directory exceeds its entry bound");
      }
      if (
        entry.isSymbolicLink() ||
        /[/\\\x00-\x1f\x7f]/.test(entry.name) ||
        (!entry.isFile() && !entry.isDirectory())
      ) {
        continue;
      }
      try { sourcePath(join(canonical, entry.name)); }
      catch { continue; }
      entries.push({ name: entry.name, directory: entry.isDirectory() });
    }
    const after = await handle.stat();
    if (
      after.mtimeMs !== before.mtimeMs ||
      after.ctimeMs !== before.ctimeMs
    ) {
      throw new Error("Source directory changed during retrieval");
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    return {
      kind: "directory",
      path: relative(sourceRoot, canonical).split(sep).join("/"),
      entries,
    };
  } finally {
    await handle.close();
  }
}

function mediaError(message: string): Error {
  const error = new Error(message); error.name = "VideoError"; return error;
}
function killMediaChild(child: ChildProcess): void {
  if (!child.pid) return;
  try { process.kill(-child.pid, "SIGKILL"); }
  catch (error) { if (!record(error) || error.code !== "ESRCH") throw error; }
}
function killAllMedia(): void {
  const failures: unknown[] = [];
  for (const child of mediaChildren) { try { killMediaChild(child); } catch (error) { failures.push(error); } }
  if (failures.length) throw new AggregateError(failures, "Media process-group cleanup failed");
}
async function runMediaProcess(binary: "/usr/bin/ffmpeg" | "/usr/bin/ffprobe", args: readonly string[], signal: AbortSignal, deadline: number, stdoutLimit: number): Promise<Buffer> {
  signal.throwIfAborted();
  const remaining = deadline - Date.now();
  if (remaining <= 0) throw mediaError("Video operation exceeded its time bound");
  const child = spawn(binary, [...args], { cwd: sourceRoot, detached: true,
    env: { PATH: "/usr/bin:/bin", HOME: process.env.TMPDIR!, TMPDIR: process.env.TMPDIR!, LANG: "C", LC_ALL: "C" },
    stdio: ["ignore", "pipe", "pipe"] });
  mediaChildren.add(child);
  const complete = Promise.withResolvers<Buffer>();
  const stdout: Buffer[] = [], stderr: Buffer[] = [];
  let stdoutBytes = 0, stderrBytes = 0, closed = false;
  let failure: Error | undefined;
  const fail = (error: Error): void => {
    failure ??= error;
    try { killMediaChild(child); }
    catch (cleanupError) { failure = new AggregateError([failure, cleanupError], "Media operation and cleanup failed"); }
  };
  const abort = (): void => fail(new DOMException("Video operation cancelled", "AbortError"));
  const timer = setTimeout(() => fail(mediaError("Video operation exceeded its time bound")), remaining);
  signal.addEventListener("abort", abort, { once: true });
  child.once("spawn", () => { if (failure || signal.aborted) abort(); });
  child.once("error", error => fail(mediaError(`The admitted Linux media executable ${binary} could not start: ${error.message}`)));
  child.stdout!.on("data", (chunk: Buffer) => {
    stdoutBytes += chunk.length;
    if (stdoutBytes > stdoutLimit) { fail(mediaError("Media stdout exceeded its byte bound")); return; }
    stdout.push(chunk);
  });
  child.stderr!.on("data", (chunk: Buffer) => {
    stderrBytes += chunk.length;
    if (stderrBytes > 32768) { fail(mediaError("Media diagnostics exceeded their byte bound")); return; }
    stderr.push(chunk);
  });
  child.once("exit", () => {
    try { killMediaChild(child); } catch (error) { failure ??= error instanceof Error ? error : new Error(String(error)); }
  });
  child.once("close", (code, terminatedBy) => {
    closed = true; mediaChildren.delete(child); clearTimeout(timer); signal.removeEventListener("abort", abort);
    if (failure) { complete.reject(failure); return; }
    if (code !== 0 || terminatedBy) {
      const diagnostic = Buffer.concat(stderr).toString("utf8").replace(/[\x00-\x1f\x7f]/g, " ").slice(-300);
      complete.reject(mediaError(`Linux media process failed (${terminatedBy ?? code ?? "unknown"})${diagnostic ? `: ${diagnostic}` : ""}`));
      return;
    }
    complete.resolve(Buffer.concat(stdout, stdoutBytes));
  });
  if (signal.aborted) abort();
  try { return await complete.promise; }
  finally { if (!closed) { fail(mediaError("Media process did not complete its lifecycle")); await complete.promise.catch(() => {}); } }
}
function videoDemuxer(path: string): "mov" | "matroska" | "avi" | "asf" {
  const ext = path.slice(path.lastIndexOf(".")).toLowerCase();
  if ([".mp4", ".mov", ".m4v"].includes(ext)) return "mov";
  if ([".mkv", ".webm"].includes(ext)) return "matroska";
  if (ext === ".avi") return "avi";
  if (ext === ".wmv") return "asf";
  throw mediaError("Source is not a supported native video container");
}
function mediaInputArgs(demuxer: ReturnType<typeof videoDemuxer>, file: string): string[] {
  return ["-protocol_whitelist", "file", "-format_whitelist", demuxer === "matroska" ? "matroska,webm" : demuxer, "-f", demuxer,
    ...(demuxer === "mov" ? ["-enable_drefs", "0", "-use_absolute_path", "0"] : []), "-i", file];
}
function positiveFinite(value: unknown): number | undefined {
  const number = typeof value === "number" ? value : typeof value === "string" && value.trim() ? Number(value) : NaN;
  return Number.isFinite(number) && number > 0 ? number : undefined;
}
function mediaFrameRate(value: unknown): number | undefined {
  if (typeof value !== "string") return undefined;
  const parts = value.split("/");
  if (parts.length === 1) return positiveFinite(parts[0]);
  if (parts.length !== 2) return undefined;
  const a = positiveFinite(parts[0]), b = positiveFinite(parts[1]);
  return a && b ? a / b : undefined;
}
function metadataWord(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 && value.length <= 128 && /^[a-zA-Z0-9_+.,-]+$/.test(value) ? value : undefined;
}
async function probeMedia(input: string, demuxer: ReturnType<typeof videoDemuxer>, signal: AbortSignal, deadline: number): Promise<VideoMetadata> {
  const bytes = await runMediaProcess("/usr/bin/ffprobe", ["-v", "error", "-max_alloc", String(64 * 1024 * 1024), "-show_entries",
    "format=duration,format_name:stream=index,codec_type,codec_name,width,height,avg_frame_rate,r_frame_rate", "-of", "json", ...mediaInputArgs(demuxer, input)], signal, deadline, 128 * 1024);
  let parsed: unknown;
  try { parsed = JSON.parse(bytes.toString("utf8")); } catch { throw mediaError("ffprobe returned invalid bounded metadata"); }
  if (!record(parsed) || !Array.isArray(parsed.streams) || parsed.streams.length > 128) throw mediaError("ffprobe did not identify a bounded video stream set");
  const video: unknown = parsed.streams.find(stream => record(stream) && stream.codec_type === "video");
  const audio: unknown = parsed.streams.find(stream => record(stream) && stream.codec_type === "audio");
  if (!record(video)) throw mediaError("Container has no video stream");
  const width = positiveFinite(video.width), height = positiveFinite(video.height);
  if (!width || !height || !Number.isSafeInteger(width) || !Number.isSafeInteger(height) || width * height > MEDIA_PIXEL_LIMIT) throw mediaError("Video dimensions exceed the decode bound");
  const format = record(parsed.format) ? parsed.format : {};
  const durationSec = positiveFinite(format.duration), fps = mediaFrameRate(video.avg_frame_rate) ?? mediaFrameRate(video.r_frame_rate);
  if (durationSec !== undefined && durationSec > 365 * 86400 || fps !== undefined && fps > 100000) throw mediaError("Video metadata exceeds its bound");
  return {durationSec,videoCodec:metadataWord(video.codec_name),audioCodec:record(audio)?metadataWord(audio.codec_name):undefined,width,height,fps,formatName:metadataWord(format.format_name)};
}
async function mediaPassthroughArgs(signal: AbortSignal, deadline: number): Promise<readonly string[]> {
  if (mediaPassthrough) return mediaPassthrough;
  const output = await runMediaProcess("/usr/bin/ffmpeg", ["-version"], signal, deadline, 16384);
  const version = /^ffmpeg version (?:n)?(\d+)/m.exec(output.toString("utf8"));
  if (!version) throw mediaError("Could not identify the admitted Linux ffmpeg version");
  mediaPassthrough = Number(version[1]) < 5 ? ["-vsync", "0"] : ["-fps_mode", "passthrough"];
  return mediaPassthrough;
}
async function snapshotMedia(path: string, destination: string, maximum: number, signal: AbortSignal): Promise<{path:string;bytes:number;sha256:string}> {
  const {handle,canonical,before} = await openContainedSource(path, false);
  let target: Awaited<ReturnType<typeof fs.open>> | undefined;
  try {
    signal.throwIfAborted();
    if (before.size < 1 || before.size > maximum) throw mediaError("Video source exceeds its byte bound");
    target = await fs.open(destination, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
    const hash = createHash("sha256"), buffer = Buffer.allocUnsafe(65536);
    let position = 0;
    for (;;) {
      signal.throwIfAborted();
      const read = await handle.read(buffer, 0, buffer.length, position);
      if (!read.bytesRead) break;
      if (position + read.bytesRead > maximum) throw mediaError("Video source grew beyond its byte bound");
      const chunk = buffer.subarray(0, read.bytesRead); hash.update(chunk);
      let written = 0;
      while (written < chunk.length) {
        signal.throwIfAborted();
        const result = await target.write(chunk, written, chunk.length - written, position + written);
        if (!result.bytesWritten) throw mediaError("Video snapshot write did not advance");
        written += result.bytesWritten;
      }
      position += read.bytesRead;
    }
    const after = await handle.stat();
    if (position !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || after.nlink !== 1) throw mediaError("Video source changed during retrieval");
    return {path:relative(sourceRoot,canonical).split(sep).join("/"),bytes:position,sha256:hash.digest("hex")};
  } finally {
    const closed = await Promise.allSettled([handle.close(), target?.close()]);
    const failures = closed.filter((item):item is PromiseRejectedResult=>item.status==="rejected").map(item=>item.reason);
    if (failures.length) throw new AggregateError(failures,"Video descriptor cleanup failed");
  }
}
async function boundedMediaPng(path: string, maximum: number, signal: AbortSignal): Promise<WorkspaceVideoResult["preview"] | undefined> {
  let handle: Awaited<ReturnType<typeof fs.open>>;
  try { handle = await fs.open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch (error) { if (record(error) && error.code === "ENOENT") return undefined; throw error; }
  try {
    signal.throwIfAborted();
    const before = await handle.stat();
    if (!before.isFile() || before.nlink !== 1 || before.size > maximum) throw mediaError("Media output is not a bounded private PNG");
    if (!before.size) return undefined;
    const bytes = Buffer.allocUnsafe(before.size + 1); let length = 0;
    while (length < bytes.length) { signal.throwIfAborted(); const result = await handle.read(bytes,length,bytes.length-length,length); if (!result.bytesRead) break; length += result.bytesRead; }
    const after = await handle.stat();
    if (length !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || after.nlink !== 1 || length < 24) throw mediaError("Media PNG changed or was truncated");
    const png = bytes.subarray(0,length);
    if (!png.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]))) throw mediaError("Media output is not a PNG");
    const width = png.readUInt32BE(16), height = png.readUInt32BE(20);
    if (!width || !height || width * height > MEDIA_PIXEL_LIMIT) throw mediaError("Media PNG dimensions exceed their bound");
    const decoded = await new Bun.Image(png).metadata();
    if (decoded.width !== width || decoded.height !== height) throw mediaError("Media PNG header and decoder disagree");
    return {mimeType:"image/png",data:png.toString("base64"),bytes:png.length,sha256:createHash("sha256").update(png).digest("hex"),width,height};
  } finally { await handle.close(); }
}
async function extractMediaFrame(input: string, outputFile: string, demuxer: ReturnType<typeof videoDemuxer>, selector: NonNullable<ReturnType<typeof parseVideoSelector>>, thumbnail: boolean, signal: AbortSignal, deadline: number): Promise<void> {
  const sizing = thumbnail ? "scale=w=320:h=240:force_original_aspect_ratio=decrease,pad=320:240:(ow-iw)/2:(oh-ih)/2,setsar=1" : "scale=w='min(2048,iw)':h='min(2048,ih)':force_original_aspect_ratio=decrease,setsar=1";
  const filter = selector.kind === "frame" ? `select=eq(n\\,${selector.frame}),${sizing}` : sizing;
  await runMediaProcess("/usr/bin/ffmpeg", ["-hide_banner","-loglevel","error","-nostdin","-y","-max_alloc",String(64*1024*1024),"-threads","1","-filter_threads","1",
    ...(selector.kind === "time" ? ["-ss",String(selector.seconds)] : []), "-max_pixels",String(MEDIA_PIXEL_LIMIT), ...mediaInputArgs(demuxer,input),
    "-map","0:v:0","-an","-sn","-dn","-vf",filter, ...(selector.kind === "frame" ? [...await mediaPassthroughArgs(signal,deadline)] : []),
    "-frames:v","1","-threads","1","-c:v","png","-fs",String(thumbnail?MEDIA_THUMB_BYTES:MEDIA_PREVIEW_BYTES),outputFile],signal,deadline,0);
}
async function renderVideo(request: WorkspaceVideoRequest, signal: AbortSignal): Promise<WorkspaceVideoResult> {
  if (!Number.isSafeInteger(request.maxBytes) || request.maxBytes < 1 || request.maxBytes > MEDIA_INPUT_BYTES || request.selector !== undefined && (typeof request.selector !== "string" || request.selector.length > 64 || /[\x00-\x20\x7f]/.test(request.selector))) throw mediaError("Invalid contained video request");
  const selector = request.selector === undefined ? undefined : parseVideoSelector(request.selector);
  if (request.selector !== undefined && !selector || selector?.kind === "frame" && (selector.frame < 0 || selector.frame >= MEDIA_FRAME_LIMIT) || selector?.kind === "time" && (!Number.isFinite(selector.seconds) || selector.seconds < 0 || selector.seconds > 86400)) throw mediaError("Video selector exceeds its bound");
  signal.throwIfAborted();
  const demuxer = videoDemuxer(request.path), deadline = Date.now() + MEDIA_OPERATION_MS;
  const temp = await fs.mkdtemp(join(process.env.TMPDIR!,"workspace-media-"));
  let result: WorkspaceVideoResult | undefined; const failures: unknown[] = [];
  try {
    const input = join(temp,"source"), original = await snapshotMedia(request.path,input,request.maxBytes,signal);
    const metadata = await probeMedia(input,demuxer,signal,deadline);
    if (selector) {
      if (selector.kind === "time" && metadata.durationSec !== undefined && selector.seconds >= metadata.durationSec) throw mediaError("Selected timestamp is past the end of the container");
      const frame = join(temp,"frame.png");
      await extractMediaFrame(input,frame,demuxer,selector,false,signal,deadline);
      const preview = await boundedMediaPng(frame,MEDIA_PREVIEW_BYTES,signal);
      if (!preview) throw mediaError("No video frame exists at the requested selector");
      result = {kind:"video",...original,metadata,selector:request.selector!,frames:1,columns:1,rows:1,sampleTimesSec:selector.kind==="time"?[selector.seconds]:[],preview};
    } else {
      const times = metadata.durationSec === undefined ? [0,1,2,3,4,5] : Array.from({length:6},(_,index)=>metadata.durationSec!*(index+0.5)/6);
      const available: string[] = [], sampleTimesSec: number[] = [];
      for (const [index,seconds] of times.entries()) {
        signal.throwIfAborted(); const frame = join(temp,`thumb-${index}.png`);
        await extractMediaFrame(input,frame,demuxer,{kind:"time",seconds,raw:`${seconds}s`},true,signal,deadline);
        if (!await boundedMediaPng(frame,MEDIA_THUMB_BYTES,signal)) continue;
        available.push(frame); sampleTimesSec.push(seconds);
      }
      if (!available.length) throw mediaError("No preview frames could be extracted");
      const sheet = join(temp,"sheet.png"), inputs = available.flatMap(file=>["-protocol_whitelist","file","-f","image2","-pattern_type","none","-i",file]);
      const concat = available.map((_,index)=>`[${index}:v]`).join("");
      await runMediaProcess("/usr/bin/ffmpeg",["-hide_banner","-loglevel","error","-nostdin","-y","-max_alloc",String(64*1024*1024),"-threads","1","-filter_complex_threads","1",...inputs,"-filter_complex",`${concat}concat=n=${available.length}:v=1:a=0,tile=3x2`,"-frames:v","1","-threads","1","-c:v","png","-fs",String(MEDIA_PREVIEW_BYTES),sheet],signal,deadline,0);
      const preview = await boundedMediaPng(sheet,MEDIA_PREVIEW_BYTES,signal);
      if (!preview) throw mediaError("Linux ffmpeg did not produce a contact sheet");
      result = {kind:"video",...original,metadata,selector:null,frames:available.length,columns:3,rows:2,sampleTimesSec,preview};
    }
    signal.throwIfAborted();
  } catch (error) { failures.push(error); }
  try { await fs.rm(temp,{recursive:true,force:true}); } catch (error) { failures.push(error); }
  if (failures.length === 1) throw failures[0];
  if (failures.length) throw new AggregateError(failures,"Video operation and private-temp cleanup failed");
  return result!;
}
function queueVideo(request: WorkspaceVideoRequest, signal: AbortSignal): Promise<WorkspaceVideoResult> {
  const run = mediaTail.then(() => { signal.throwIfAborted(); if (stopping) throw new Error("Workspace worker is stopping"); return renderVideo(request,signal); });
  mediaTail = run.then(()=>{},()=>{});
  return run;
}

async function execute(message: WireRecord): Promise<void> {
  const id = message.id;
  if (typeof id !== "string" || !/^[a-zA-Z0-9-]{1,128}$/.test(id)) {
    throw new Error("Invalid workspace request ID");
  }
  if (message.type === "cancel") {
    calls.get(id)?.controller.abort();
    return;
  }
  if (calls.has(id) || calls.size >= 32) {
    throw new Error("Duplicate or excessive workspace requests");
  }
  if (typeof message.type !== "string") {
    throw new Error("Workspace request needs an operation");
  }

  const controller = new AbortController();
  calls.set(id, { controller, type: message.type });
  try {
    if (message.type === "initialize") {
      if (initialized) throw new Error("Workspace worker already initialized");
      if (
        !Number.isSafeInteger(message.maxExecutionMs) ||
        Number(message.maxExecutionMs) <= 0 ||
        Number(message.maxExecutionMs) > 2_147_000_000 ||
        typeof message.pythonInterpreter !== "string" ||
        !isAbsolute(message.pythonInterpreter) ||
        /[\x00-\x1f\x7f]/.test(message.pythonInterpreter)
      ) {
        throw new Error("Invalid host execution configuration");
      }
      maxExecutionMs = Number(message.maxExecutionMs);
      interpreter = message.pythonInterpreter;
      session.settings = bareSettings();

      // No global-state, MCP, SSH or model-backed URL fallback in the worker.
      const router = InternalUrlRouter.instance();
      for (const scheme of [...router.specs().keys()]) {
        if (!["local", "artifact", "proc"].includes(scheme)) {
          router.unregister(scheme);
        }
      }
      await buildTools();
      initialized = true;
      send({ type: "ack", id, result: { operation: "initialize" } });
      return;
    }
    if (!initialized) throw new Error("Workspace worker is not initialized");

    if (message.type === "configure") {
      await configure(message.configuration, controller.signal);
      send({ type: "ack", id, result: { operation: "configure" } });
      return;
    }

    if (message.type === "adopt-session") {
      if (!validSessionId(message.sessionId)) {
        throw new Error("Invalid native session identity");
      }
      await adoptPythonSession(message.sessionId, controller.signal);
      send({
        type: "ack",
        id,
        result: {
          operation: "adopt-session",
          sessionId: message.sessionId,
        },
      });
      return;
    }

    if (message.type === "source") {
      const request = message.request;
      if (!record(request) || typeof request.path !== "string") {
        throw new Error("Malformed source request");
      }
      let result: unknown;
      if (request.operation === "read" && typeof request.maxBytes === "number") {
        result = await readSource(
          request.path,
          request.maxBytes,
          controller.signal,
        );
      } else if (
        request.operation === "list" &&
        typeof request.maxEntries === "number"
      ) {
        result = await listSource(
          request.path,
          request.maxEntries,
          controller.signal,
        );
      } else if (request.operation === "video" && typeof request.maxBytes === "number" && (request.selector === undefined || typeof request.selector === "string")) {
        result = await queueVideo({operation:"video",path:request.path,maxBytes:request.maxBytes,...(request.selector===undefined?{}:{selector:request.selector})},controller.signal);
      } else {
        throw new Error("Unknown source operation");
      }
      send({ type: "source-result", id, result });
      return;
    }

    if (message.type === "user-bash") {
      if (typeof message.command !== "string") {
        throw new Error("Malformed user bash request");
      }
      if (
        message.sessionId !== undefined &&
        (!validSessionId(message.sessionId) ||
          message.sessionId !== adoptedSession)
      ) {
        throw new Error("User bash session has not been adopted");
      }
      const result = await withActiveSettings(session.settings, () =>
        executeBash(message.command as string, {
          cwd: sourceRoot,
          signal: controller.signal,
          timeout: boundedTimeout(message.timeoutMs),
          sessionKey: adoptedSession
            ? `workspace-user-bash:${adoptedSession}`
            : "workspace-user-bash",
          onChunk: chunk => {
            send({
              type: "user-chunk",
              id,
              language: "bash",
              chunk,
            });
          },
        }),
      );
      send({ type: "bash-result", id, result });
      return;
    }

    if (message.type === "user-python") {
      if (
        typeof message.code !== "string" ||
        !validSessionId(message.sessionId) ||
        message.sessionId !== adoptedSession ||
        (message.reset !== undefined && typeof message.reset !== "boolean")
      ) {
        throw new Error("Malformed or stale native Python request");
      }
      const timeoutMs = boundedTimeout(message.timeoutMs);
      const code = message.code;
      const chatId = message.sessionId;
      pythonQueued++;
      const run = pythonTail.then(async () => {
        if (chatId !== adoptedSession) {
          throw new Error("Python chat changed before execution");
        }
        controller.signal.throwIfAborted();
        if (message.reset === true) {
          await disposeKernelSessionsByOwner(kernelOwnerId);
          controller.signal.throwIfAborted();
        }

        // Explicit interpreter: no project/managed-runtime discovery fallback.
        const pythonPath = await fs.realpath(interpreter);
        if (!(await fs.stat(pythonPath)).isFile()) {
          throw new Error("Registered Python interpreter is not a regular file");
        }
        const artifact = await session.allocateOutputArtifact!("python");
        return withActiveSettings(session.settings, () =>
          executePython(code, {
            cwd: sourceRoot,
            interpreter: pythonPath,
            sessionId: pythonSessionId(chatId),
            kernelOwnerId,
            kernelMode: "session",
            timeoutMs,
            signal: controller.signal,
            artifactsDir: artifacts,
            artifactPath: artifact.path,
            artifactId: artifact.id,
            localRoots: { local: join(artifacts, "local") },
            // Deliberately omit toolSession: no host tool/model bridge server,
            // credentials, auth session, or new socket authority is introduced.
            onChunk: chunk => {
              send({
                type: "user-chunk",
                id,
                language: "python",
                sessionId: chatId,
                chunk,
              });
            },
          }),
        );
      });
      pythonTail = run.then(
        () => {},
        () => {},
      );
      try {
        const result = await run;
        send({ type: "python-result", id, result });
      } finally {
        pythonQueued--;
      }
      return;
    }

    if (message.type !== "execute") {
      throw new Error("Unknown workspace operation");
    }
    if (
      typeof message.name !== "string" ||
      !tools.has(message.name) ||
      typeof message.toolCallId !== "string" ||
      message.toolCallId.length > 1024 ||
      !record(message.params)
    ) {
      throw new Error("Malformed native tool request");
    }

    const tool = tools.get(message.name)!;
    // All six pinned native schemas are ArkType schemas.
    const params = tool.parameters.assert(message.params);

    if (message.name === "bash") {
      const timeout = (params as { timeout?: number }).timeout;
      if (
        timeout === 0 ||
        timeout !== undefined && timeout * 1000 > maxExecutionMs
      ) {
        throw new Error("Bash timeout exceeds the host ceiling");
      }
      const service = params as {
        name?: string;
        ready?: { timeout?: number };
      };
      if (service.name !== undefined) {
        if (!configuration || !serviceClient) {
          throw new Error("Named services require an attached native owner");
        }
        if (
          service.ready &&
          (service.ready.timeout ?? 30) >
            Math.min(
              configuration.ceilings.maxReadySeconds,
              maxExecutionMs / 1000,
            )
        ) {
          throw new Error("Readiness timeout exceeds the host ceiling");
        }
        const listed = await serviceClient.request(
          { op: "list" },
          controller.signal,
        );
        if (listed.op !== "list") throw new Error("Invalid native service list");
        const live = listed.daemons.filter(
          daemon => daemon.state !== "exited" && daemon.state !== "failed",
        );
        if (
          live.length + jobs.getRunningJobs().length >=
          configuration.ceilings.maxJobs
        ) {
          throw new Error("Contained background job/service ceiling reached");
        }
      }
    }

    if (message.serviceId !== undefined) {
      const path = (params as { path?: string }).path;
      const target = /^proc:\/\/([^/:]+)(?:\/|:|$)/.exec(path ?? "");
      if (!target || typeof message.serviceId !== "string" || !serviceClient) {
        throw new Error("Invalid service generation guard");
      }
      const described = await serviceClient.request(
        { op: "describe", name: target[1] },
        controller.signal,
      );
      if (
        described.op !== "describe" ||
        described.daemon.id !== message.serviceId
      ) {
        throw new Error("Stale service generation");
      }
    }

    const result = await withActiveSettings(session.settings, () =>
      tool.execute(
        message.toolCallId as string,
        params,
        controller.signal,
        update => {
          // Async BashTool retains this callback beyond its start RPC. Native
          // job events own subsequent progress; do not emit an expired RPC ID.
          if (calls.has(id)) {
            send({ type: "progress", id, result: update });
          }
        },
      ),
    );
    send({ type: "result", id, result });
  } catch (error) {
    const code =
      record(error) &&
      typeof error.code === "string" &&
      /^[A-Z][A-Z0-9_]{0,31}$/.test(error.code)
        ? error.code
        : undefined;
    send({
      type: "error",
      id,
      name: error instanceof Error ? error.name : "Error",
      message: error instanceof Error ? error.message : String(error),
      ...(code ? { code } : {}),
    });
  } finally {
    calls.delete(id);
  }
}

function dispatch(message: WireRecord): Promise<void> {
  const params = record(message.params) ? message.params : undefined;
  const serializedService =
    message.serviceId !== undefined ||
    message.type === "execute" &&
      message.name === "bash" &&
      params?.name !== undefined;
  if (!serializedService) return execute(message);
  const run = serviceTail.then(() => execute(message));
  serviceTail = run.catch(() => {});
  return run;
}

async function stop(): Promise<void> {
  if (stopping) return;
  stopping = true;
  for (const call of calls.values()) call.controller.abort();
  const callbackFailures: unknown[] = [];
  for (const callback of disposal) { try { callback(); } catch (error) { callbackFailures.push(error); } }
  try { killAllMedia(); } catch (error) { callbackFailures.push(error); }

  const results = await Promise.allSettled([
    pythonTail,
    serviceTail,
    mediaTail,
    disposeKernelSessionsByOwner(kernelOwnerId),
    serviceClient?.dispose(),
    jobs.dispose({ timeoutMs: 1000 }),
  ]);
  await output;
  const failures = [...callbackFailures, ...results
    .filter((value): value is PromiseRejectedResult => value.status === "rejected")
    .map(value => value.reason)];
  if (failures.length) {
    throw new AggregateError(failures, "Workspace native resource cleanup failed");
  }
}

send({ type: "ready", protocol: 4, names });
let input = Buffer.alloc(0);
try {
  for await (const chunk of process.stdin) {
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    input = Buffer.concat([input, data]);
    let end: number;
    while ((end = input.indexOf(10)) >= 0) {
      if (end > maxMessageBytes) {
        throw new Error("Workspace request exceeds message bound");
      }
      const message: unknown = JSON.parse(
        input.subarray(0, end).toString("utf8"),
      );
      input = input.subarray(end + 1);
      if (!record(message)) throw new Error("Malformed workspace IPC message");
      void dispatch(message).catch(fatal);
    }
    if (input.length > maxMessageBytes) {
      throw new Error("Workspace request exceeds message bound");
    }
  }
  if (input.length) throw new Error("Truncated workspace IPC request");
} finally {
  await stop();
}
