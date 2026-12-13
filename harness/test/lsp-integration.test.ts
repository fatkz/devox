import { afterEach, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  truncateSync,
  watch,
  writeFileSync,
} from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import type { AgentToolResult } from "@oh-my-pi/pi-agent-core";
import { installLspHostPolicy } from "@oh-my-pi/pi-coding-agent/lsp/host-policy";
import { applyEditsThenRename } from "@oh-my-pi/pi-coding-agent/lsp/edits";
import type {
  LspEditContext,
  LspMutation,
} from "@oh-my-pi/pi-coding-agent/lsp/host-policy";
import {
  createLspIntegration,
  createTypescriptLspServer,
  type AdmittedLspServer,
  type LspAction,
  type LspIntegration,
  type LspIntegrationOptions,
  type LspServerState,
} from "../src/lsp-integration";
import {
  canonicalLspUri,
  LspOperation,
  LspPolicy,
  workspaceLspPath,
} from "../src/lsp-policy";
import {
  spawnIsolatedWorker,
  type IsolatedWorker,
  type IsolatedWorkerOptions,
} from "../src/worker-isolation";

const directories: string[] = [];
const adapters: LspIntegration[] = [];
const listeners: Server[] = [];
const allActions: LspAction[] = [
  "diagnostics",
  "definition",
  "references",
  "hover",
  "symbols",
  "rename",
  "rename_file",
  "code_actions",
  "type_definition",
  "implementation",
  "status",
  "reload",
  "capabilities",
  "request",
];

afterEach(async () => {
  const failures: unknown[] = [];
  for (const adapter of adapters.splice(0)) {
    try {
      await adapter.close();
    } catch (error) {
      failures.push(error);
    }
  }
  for (const listener of listeners.splice(0)) listener.close();
  for (const path of directories.splice(0)) {
    rmSync(path, { recursive: true, force: true });
  }
  if (failures.length) throw new AggregateError(failures, "LSP fixture cleanup failed");
});

function directory(): string {
  const root = realpathSync(process.platform === "linux" ? "/var/tmp" : tmpdir());
  const path = mkdtempSync(join(root, "contained-lsp-test-"));
  directories.push(path);
  return path;
}

function text(result: AgentToolResult): string {
  return result.content
    .filter(part => part.type === "text")
    .map(part => part.text)
    .join("\n");
}

function success(result: AgentToolResult): boolean | undefined {
  return (result.details as { success?: boolean } | undefined)?.success;
}

function invoke(
  adapter: LspIntegration,
  params: Record<string, unknown>,
  signal?: AbortSignal,
) {
  return adapter.tools[0]!.execute(
    randomUUID(),
    params,
    signal,
    undefined,
    undefined as never,
  );
}

function waitForFile(path: string): Promise<void> {
  if (existsSync(path)) return Promise.resolve();
  const completion = Promise.withResolvers<void>();
  const watcher = watch(dirname(path), () => {
    if (existsSync(path)) completion.resolve();
  });
  const timeout = setTimeout(
    () => completion.reject(new Error(`Missing language-server signal: ${path}`)),
    15_000,
  );
  watcher.once("error", completion.reject);
  if (existsSync(path)) completion.resolve();
  return completion.promise.finally(() => {
    clearTimeout(timeout);
    watcher.close();
  });
}

async function fixture(
  workspace: string,
  servers: AdmittedLspServer[],
  options: Partial<LspIntegrationOptions> = {},
): Promise<LspIntegration> {
  const adapter = await createLspIntegration({
    workspace,
    workspaceAccess: "read-write",
    actions: allActions,
    servers,
    approveMutation: () => true,
    ...options,
  });
  adapters.push(adapter);
  return adapter;
}

const linuxTest = process.platform === "linux" ? test : test.skip;

function typescriptServer(): AdmittedLspServer {
  const root = join(import.meta.dir, "../node_modules");
  const tls = join(root, "typescript-language-server");
  const ts = join(root, "typescript");

  for (const [path, name, version] of [
    [tls, "typescript-language-server", "6.0.2"],
    [ts, "typescript", "6.0.3"],
  ] as const) {
    if (!existsSync(join(path, "package.json"))) {
      throw new Error(
        `LSP acceptance prerequisite missing: parent must provision ${name}@${version}; absence is not a feature skip`,
      );
    }
    const manifest = JSON.parse(readFileSync(join(path, "package.json"), "utf8"));
    if (manifest.name !== name || manifest.version !== version) {
      throw new Error(`LSP acceptance requires exact ${name}@${version}`);
    }
  }

  const node = Bun.which("node");
  if (!node) throw new Error("LSP acceptance requires approved Node >=22.22.2");

  return createTypescriptLspServer({
    nodeExecutable: realpathSync(node),
    languageServerRoot: realpathSync(tls),
    typescriptRoot: realpathSync(ts),
  });
}

function project(workspace: string): void {
  writeFileSync(
    join(workspace, "tsconfig.json"),
    JSON.stringify({
      compilerOptions: {
        strict: true,
        noEmit: true,
        target: "ES2022",
        module: "ESNext",
        moduleResolution: "Bundler",
      },
      files: ["library.ts", "consumer.ts"],
    }),
  );
  writeFileSync(
    join(workspace, "library.ts"),
    'export function greet(name: string): string { return `hello ${name}`; }\n',
  );
  writeFileSync(
    join(workspace, "consumer.ts"),
    'import { greet } from "./library";\n' +
      'export const message = greet("reader");\n' +
      'export const invalid: number = "wrong";\n',
  );
}

linuxTest("genuine TLS definitions references diagnostics and approved rename change real files", async () => {
  const workspace = directory();
  project(workspace);
  const approvals: string[] = [];
  const adapter = await fixture(workspace, [typescriptServer()], {
    approveMutation: request => {
      approvals.push(request.params.action);
      return true;
    },
  });

  expect(adapter.status()[0]?.status).toBe("ready");
  const definition = await invoke(adapter, {
    action: "definition",
    file: "consumer.ts",
    line: 2,
    symbol: "greet",
  });
  expect(success(definition)).toBe(true);
  expect(text(definition)).toContain("library.ts");

  const references = await invoke(adapter, {
    action: "references",
    file: "library.ts",
    line: 1,
    symbol: "greet",
  });
  expect(success(references)).toBe(true);
  expect(text(references)).toContain("consumer.ts");

  const diagnostics = await invoke(adapter, {
    action: "diagnostics",
    file: "consumer.ts",
  });
  expect(text(diagnostics)).toMatch(/not assignable|2322/);

  await invoke(adapter, {
    action: "rename",
    file: "library.ts",
    line: 1,
    symbol: "greet",
    new_name: "welcome",
    apply: false,
  });
  expect(readFileSync(join(workspace, "library.ts"), "utf8")).toContain("function greet");
  expect(adapter.commits()).toHaveLength(0);

  const renamed = await invoke(adapter, {
    action: "rename",
    file: "library.ts",
    line: 1,
    symbol: "greet",
    new_name: "welcome",
    apply: true,
  });
  expect(success(renamed)).toBe(true);
  expect(readFileSync(join(workspace, "library.ts"), "utf8")).toContain("function welcome");
  expect(readFileSync(join(workspace, "consumer.ts"), "utf8")).toContain('welcome("reader")');
  expect(adapter.commits().filter(commit => commit.kind === "write").length).toBeGreaterThanOrEqual(2);

  expect(
    text(
      await invoke(adapter, {
        action: "definition",
        file: "consumer.ts",
        line: 2,
        symbol: "welcome",
      }),
    ),
  ).toContain("library.ts");
  expect(approvals).toEqual(["rename", "rename"]);
}, 120_000);

linuxTest("missing executable is a prerequisite failure rather than a skipped feature", async () => {
  await expect(
    createLspIntegration({
      workspace: directory(),
      workspaceAccess: "read-write",
      actions: allActions,
      servers: [{
        name: "missing",
        executable: "/definitely-not-installed/language-server",
        args: ["--stdio"],
        fileTypes: [".ts"],
      }],
    }),
  ).rejects.toThrow(/prerequisite|provision|runtime/i);
});

test("canonical WorkspaceEdit URIs reject aliases traversal symlinks and external paths", () => {
  const workspace = directory();
  const outside = directory();
  const file = join(workspace, "file.ts");
  const protectedFile = join(outside, "protected.ts");
  writeFileSync(file, "inside\n");
  writeFileSync(protectedFile, "protected\n");
  symlinkSync(protectedFile, join(workspace, "escape.ts"));

  for (const value of [
    file,
    pathToFileURL(protectedFile).href,
    `file://localhost${file}`,
    `${pathToFileURL(file).href}?query`,
    `${pathToFileURL(file).href}#fragment`,
    pathToFileURL(file).href.replace("/file.ts", "/%2e%2e/file.ts"),
    "https://example.invalid/file.ts",
  ]) {
    expect(() => canonicalLspUri(workspace, value)).toThrow();
  }

  expect(() => workspaceLspPath(workspace, "escape.ts")).toThrow("Symlink");
  expect(() => workspaceLspPath(workspace, "../protected.ts")).toThrow();
  expect(readFileSync(protectedFile, "utf8")).toBe("protected\n");
});

function renamePolicy(
  workspace: string,
  controller: AbortController,
  onCommit?: () => void,
): LspPolicy {
  return new LspPolicy({
    workspace,
    grant: { workspaceAccess: "read-write", actions: ["rename_file"] },
    configs: {},
    signal: new AbortController().signal,
    onCommit,
  });
}

test("completed writes are recorded and expected postimages advance after cancellation", async () => {
  const workspace = directory();
  const file = join(workspace, "reference.ts");
  const source = join(workspace, "source.ts");
  const dest = join(workspace, "dest.ts");
  writeFileSync(file, "old\n");
  writeFileSync(source, "export {};\n");

  const controller = new AbortController();
  const receipts: string[] = [];
  const policy = renamePolicy(workspace, controller, () => receipts.push("completed"));
  const operation = policy.begin(
    "completed-after-cancel",
    { action: "rename_file", file: source, new_name: dest },
    true,
    controller.signal,
  );
  const context: LspEditContext = { cwd: workspace, signal: controller.signal };

  await policy.run(operation, async () => {
    policy.beforeRenameFiles(
      [{
        filePath: file,
        edits: [{
          range: { start: { line: 0, character: 0 }, end: { line: 0, character: 3 } },
          newText: "new",
        }],
      }],
      source,
      dest,
      context,
    );
    const mutation: LspMutation = {
      kind: "write",
      path: file,
      before: "old\n",
      after: "new\n",
    };
    policy.beforeCommit(mutation, context, "apply");
    await Bun.write(file, mutation.after);
    controller.abort();
    policy.afterCommit(mutation, context);
    expect(operation.completed).toEqual([mutation]);
    expect(() =>
      policy.beforeCommit(
        { kind: "write", path: file, before: "new\n", after: "later\n" },
        context,
        "apply",
      ),
    ).toThrow();
  });

  expect(readFileSync(file, "utf8")).toBe("new\n");
  expect(receipts).toEqual(["completed"]);
});

test("native rename recovery permits only the recorded inverse after cancellation", async () => {
  const workspace = directory();
  const reference = join(workspace, "reference.ts");
  const source = join(workspace, "source.ts");
  const dest = join(workspace, "dest.ts");
  writeFileSync(reference, "old\n");
  writeFileSync(source, "export {};\n");

  const controller = new AbortController();
  let commits = 0;
  const policy = renamePolicy(workspace, controller, () => {
    if (++commits === 1) controller.abort();
  });
  const uninstall = installLspHostPolicy(policy);
  const operation = policy.begin(
    "recover",
    { action: "rename_file", file: source, new_name: dest },
    true,
    controller.signal,
  );

  try {
    await expect(
      policy.run(operation, () =>
        applyEditsThenRename(
          [{
            filePath: reference,
            edits: [{
              range: { start: { line: 0, character: 0 }, end: { line: 0, character: 3 } },
              newText: "new",
            }],
          }],
          source,
          dest,
          { cwd: workspace, signal: controller.signal },
        ),
      ),
    ).rejects.toThrow();
    expect(readFileSync(reference, "utf8")).toBe("old\n");
    expect(existsSync(source)).toBe(true);
    expect(existsSync(dest)).toBe(false);
    expect(operation.completed.map(mutation => mutation.kind)).toEqual(["write", "write"]);
  } finally {
    uninstall();
  }
});

test("native compensating recovery refuses to overwrite an intervening editor change", async () => {
  const workspace = directory();
  const reference = join(workspace, "reference.ts");
  const source = join(workspace, "source.ts");
  const dest = join(workspace, "dest.ts");
  writeFileSync(reference, "old\n");
  writeFileSync(source, "export {};\n");

  const controller = new AbortController();
  let changed = false;
  const policy = renamePolicy(workspace, controller, () => {
    if (!changed) {
      changed = true;
      writeFileSync(reference, "editor's newer contents\n");
      controller.abort();
    }
  });
  const uninstall = installLspHostPolicy(policy);
  const operation = policy.begin(
    "recovery-refusal",
    { action: "rename_file", file: source, new_name: dest },
    true,
    controller.signal,
  );

  try {
    await expect(
      policy.run(operation, () =>
        applyEditsThenRename(
          [{
            filePath: reference,
            edits: [{
              range: { start: { line: 0, character: 0 }, end: { line: 0, character: 3 } },
              newText: "new",
            }],
          }],
          source,
          dest,
          { cwd: workspace, signal: controller.signal },
        ),
      ),
    ).rejects.toThrow(/restoration|recovery|incomplete/i);
    expect(readFileSync(reference, "utf8")).toBe("editor's newer contents\n");
    expect(existsSync(source)).toBe(true);
    expect(existsSync(dest)).toBe(false);
  } finally {
    uninstall();
  }
});

test("directory rename compares descendant additions and deletions, not just directory stat", async () => {
  for (const drift of ["addition", "deletion"] as const) {
    const workspace = directory();
    const source = join(workspace, "source");
    const dest = join(workspace, "dest");
    mkdirSync(source);
    writeFileSync(join(source, "existing.ts"), "original\n");

    const controller = new AbortController();
    const policy = renamePolicy(workspace, controller);
    const operation = policy.begin(
      drift,
      { action: "rename_file", file: source, new_name: dest },
      true,
      controller.signal,
    );

    if (drift === "addition") writeFileSync(join(source, "new.ts"), "new\n");
    else rmSync(join(source, "existing.ts"));

    const uninstall = installLspHostPolicy(policy);
    try {
      await expect(
        policy.run(operation, () =>
          applyEditsThenRename([], source, dest, {
            cwd: workspace,
            signal: controller.signal,
          }),
        ),
      ).rejects.toThrow(/Stale|descendant/);
      expect(existsSync(source)).toBe(true);
      expect(existsSync(dest)).toBe(false);
    } finally {
      uninstall();
    }
  }
});

test("sequential edits sharing a cancellation signal retain exact late recovery", async () => {
  const workspace = directory();
  const reference = join(workspace, "reference.ts");
  const source = join(workspace, "source.ts");
  const dest = join(workspace, "dest.ts");
  writeFileSync(reference, "initial\n");
  writeFileSync(source, "export {};\n");

  const controller = new AbortController();
  const policy = renamePolicy(workspace, controller);
  let lastContext: LspEditContext | undefined;
  let lastWrite: Extract<LspMutation, { kind: "write" }> | undefined;

  for (let index = 0; index < 32; index++) {
    const before = readFileSync(reference, "utf8");
    const mutation: Extract<LspMutation, { kind: "write" }> = {
      kind: "write",
      path: reference,
      before,
      after: `revision-${index}\n`,
    };
    const context: LspEditContext = {
      cwd: workspace,
      signal: controller.signal,
    };
    const operation = policy.begin(
      `retire-${index}`,
      { action: "rename_file", file: source, new_name: dest },
      true,
      controller.signal,
    );
    await policy.run(operation, async () => {
      policy.beforeRenameFiles(
        [{ filePath: reference, edits: [] }],
        source,
        dest,
        context,
      );
      policy.beforeCommit(mutation, context, "apply");
      await Bun.write(reference, mutation.after);
      policy.afterCommit(mutation, context);
    });
    lastContext = context;
    lastWrite = mutation;
  }

  const inverse: LspMutation = {
    kind: "write",
    path: reference,
    before: lastWrite!.after,
    after: lastWrite!.before!,
  };
  policy.beforeCommit(inverse, lastContext!, "recovery");
  await Bun.write(reference, inverse.after);
  policy.afterCommit(inverse, lastContext!);
  expect(readFileSync(reference, "utf8")).toBe(lastWrite!.before!);
});

test("a finished command-timeout operation forbids reuse until its submitted write has a completion fact", async () => {
  const workspace = directory();
  const reference = join(workspace, "reference.ts");
  const source = join(workspace, "source.ts");
  const dest = join(workspace, "dest.ts");
  writeFileSync(reference, "old\n");
  writeFileSync(source, "export {};\n");

  const controller = new AbortController();
  const command = new AbortController();
  const policy = renamePolicy(workspace, controller);
  const context: LspEditContext = { cwd: workspace, signal: command.signal };
  const operation = policy.begin(
    "command-timeout",
    { action: "rename_file", file: source, new_name: dest },
    true,
    controller.signal,
  );
  const mutation: Extract<LspMutation, { kind: "write" }> = {
    kind: "write",
    path: reference,
    before: "old\n",
    after: "written\n",
  };
  let submitted: Promise<number> | undefined;
  const timeout = new DOMException("Native executeCommand deadline", "TimeoutError");

  // Exercise the callback ordering caused by an independent native command
  // timeout: a real write is submitted, invocation finishes, and its completion
  // callback arrives later. No fake filesystem result or sleep is used.
  await expect(
    policy.run(operation, async () => {
      policy.beforeRenameFiles(
        [{ filePath: reference, edits: [] }],
        source,
        dest,
        context,
      );
      policy.beforeCommit(mutation, context, "apply");
      submitted = Bun.write(reference, mutation.after);
      command.abort(timeout);
      throw timeout;
    }),
  ).rejects.toThrow("Native executeCommand deadline");

  expect(operation.finished).toBe(true);
  expect(policy.unsettledCommits()).toBe(1);
  expect(() =>
    policy.begin(
      "unsafe-reuse",
      { action: "rename_file", file: source, new_name: dest },
      true,
      controller.signal,
    ),
  ).toThrow("lacks a completion fact");

  await submitted!;
  policy.afterCommit(mutation, context);
  expect(operation.completed).toEqual([mutation]);
  expect(policy.unsettledCommits()).toBe(0);

  const next = policy.begin(
    "safe-reuse",
    { action: "rename_file", file: source, new_name: dest },
    true,
    controller.signal,
  );
  await policy.run(next, async () => {});
  expect(readFileSync(reference, "utf8")).toBe("written\n");
});

test("authored postimages exceeding the file revision bound are rejected before a syscall", async () => {
  const workspace = directory();
  const reference = join(workspace, "reference.ts");
  const source = join(workspace, "source.ts");
  const dest = join(workspace, "dest.ts");
  writeFileSync(reference, "old\n");
  writeFileSync(source, "export {};\n");
  const controller = new AbortController();
  const policy = renamePolicy(workspace, controller);
  const operation = policy.begin(
    "oversized-file",
    { action: "rename_file", file: source, new_name: dest },
    true,
    controller.signal,
  );
  const context: LspEditContext = { cwd: workspace, signal: controller.signal };

  await policy.run(operation, async () => {
    policy.beforeRenameFiles(
      [{ filePath: reference, edits: [] }],
      source,
      dest,
      context,
    );
    expect(() =>
      policy.beforeCommit(
        {
          kind: "write",
          path: reference,
          before: "old\n",
          after: "x".repeat(16 * 1024 * 1024 + 1),
        },
        context,
        "apply",
      ),
    ).toThrow("file revision bound");
  });
  expect(readFileSync(reference, "utf8")).toBe("old\n");
  expect(operation.completed).toHaveLength(0);
  expect(policy.unsettledCommits()).toBe(0);
});

linuxTest("authored postimages cannot grow the workspace past its aggregate revision bound", async () => {
  const workspace = directory();
  const reference = join(workspace, "reference.ts");
  const source = join(workspace, "source.ts");
  const dest = join(workspace, "dest.ts");
  writeFileSync(reference, "old\n");
  writeFileSync(source, "export {};\n");

  // Real regular sparse files keep fixture disk allocation small while the
  // policy still reads/hashes the actual 128 MiB-bounded baseline.
  for (let index = 0; index < 8; index++) {
    const file = join(workspace, `baseline-${index}.bin`);
    writeFileSync(file, "");
    truncateSync(file, 16 * 1024 * 1024 - (index === 7 ? 1024 : 0));
  }

  const controller = new AbortController();
  const policy = renamePolicy(workspace, controller);
  const operation = policy.begin(
    "oversized-workspace",
    { action: "rename_file", file: source, new_name: dest },
    true,
    controller.signal,
  );
  const context: LspEditContext = { cwd: workspace, signal: controller.signal };

  await policy.run(operation, async () => {
    policy.beforeRenameFiles(
      [{ filePath: reference, edits: [] }],
      source,
      dest,
      context,
    );
    expect(() =>
      policy.beforeCommit(
        {
          kind: "write",
          path: reference,
          before: "old\n",
          after: "x".repeat(2048),
        },
        context,
        "apply",
      ),
    ).toThrow("workspace revision bounds");
  });

  expect(readFileSync(reference, "utf8")).toBe("old\n");
  expect(operation.completed).toHaveLength(0);
  expect(policy.unsettledCommits()).toBe(0);
}, 120_000);

/**
 * Boundary peers are not semantic acceptance. Their actual stdio transport,
 * SDK client, native edit executor, Linux mounts, and process cleanup are real.
 */
const peerSource = String.raw`
import fs from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const options = JSON.parse(process.argv[2]);
if (options.mode === "child") {
  fs.writeFileSync("child-started", "yes");
  setTimeout(() => fs.writeFileSync("survived-cancel", "unsafe"), 2000);
  setInterval(() => {}, 1000);
} else {
  let pending = Buffer.alloc(0);
  let next = 10000;
  const documents = new Map();
  const responses = new Map();

  function send(message, done) {
    const body = JSON.stringify({ jsonrpc: "2.0", ...message });
    process.stdout.write(
      "Content-Length: " + Buffer.byteLength(body) + "\r\n\r\n" + body,
      done,
    );
  }

  function request(method, params) {
    const id = "server-" + next++;
    const completion = Promise.withResolvers();
    responses.set(id, completion);
    send({ id, method, params });
    return completion.promise;
  }

  function edit(uri, newText) {
    return {
      changes: {
        [uri]: [{
          range: {
            start: { line: 0, character: 0 },
            end: { line: 0, character: 0 },
          },
          newText,
        }],
      },
    };
  }

  function release(name) {
    const completion = Promise.withResolvers();
    const watcher = fs.watch(".", (_event, file) => {
      if (file === name && fs.existsSync(name)) { watcher.close(); completion.resolve(); }
    });
    if (fs.existsSync(name)) { watcher.close(); completion.resolve(); }
    return completion.promise;
  }

  async function receive(message) {
    if (!message.method && responses.has(message.id)) {
      const completion = responses.get(message.id);
      responses.delete(message.id);
      completion.resolve(message.result);
      return;
    }
    if (message.method === "initialize") {
      if (options.mode === "reloadfail" && fs.existsSync("initialized-once")) {
        process.exit(7);
      }
      if (options.mode === "reloadfail") fs.writeFileSync("initialized-once", "yes");
      send({
        id: message.id,
        result: {
          capabilities: {
            textDocumentSync: 1,
            definitionProvider: true,
            referencesProvider: true,
            hoverProvider: true,
            renameProvider: true,
            codeActionProvider: true,
          },
        },
      });
      return;
    }
    if (message.method === "initialized") {
      send({
        method: "$/progress",
        params: {
          token: options.label || "peer",
          value: { kind: "begin", title: options.label || "peer" },
        },
      });
      // This peer starts project loading only after receiving its first document.
      if (options.mode === "diagnostics-cold") return;
      send({
        method: "$/progress",
        params: {
          token: options.label || "peer",
          value: { kind: "end" },
        },
      });
      return;
    }
    if (message.method === "shutdown") {
      send({ id: message.id, result: null });
      return;
    }
    if (message.method === "exit") process.exit(0);

    if (message.method === "textDocument/didOpen") {
      const document = message.params.textDocument;
      documents.set(document.uri, document);
      if (options.mode === "diagnostics-cold") {
        send({
          method: "$/progress",
          params: { token: options.label || "peer", value: { kind: "end" } },
        });
      }
      if (options.mode === "diagnostics-cold" && document.uri.endsWith("/consumer.ts")) {
        send({
          method: "textDocument/publishDiagnostics",
          params: { uri: document.uri, diagnostics: [] },
        });
        // Real subprocess latency exercises asynchronous versionless reports.
        // The parent runner's fake clock cannot advance this owned LSP process.
        setTimeout(() => send({
          method: "textDocument/publishDiagnostics",
          params: {
            uri: document.uri,
            diagnostics: [{
              range: {
                start: { line: 2, character: 13 },
                end: { line: 2, character: 20 },
              },
              severity: 1,
              code: 2322,
              source: "owned-diagnostic-peer",
              message: "Owned delayed type error",
            }],
          },
        }), 750);
      } else if (options.mode === "diagnostics-cold" || options.mode === "diagnostics-clean") {
        send({
          method: "textDocument/publishDiagnostics",
          params: { uri: document.uri, version: document.version, diagnostics: [] },
        });
      }
      return;
    }
    if (message.method === "textDocument/didChange") {
      const uri = message.params.textDocument.uri;
      const previous = documents.get(uri) || {};
      documents.set(uri, {
        ...previous,
        ...message.params.textDocument,
        text: message.params.contentChanges[0].text,
      });
      return;
    }

    const uri = message.params?.textDocument?.uri;
    if (message.method === "textDocument/definition") {
      if (options.mode === "unsolicited") {
        const result = await request("workspace/applyEdit", { edit: edit(uri, "unsafe") });
        fs.writeFileSync("server-edit-result.json", JSON.stringify(result));
      }
      if (options.mode === "cancel") {
        Bun.spawn([
          process.execPath,
          "--no-env-file",
          "--no-install",
          "--config=/dev/null",
          import.meta.path,
          JSON.stringify({ mode: "child" }),
        ], { stdin: "ignore", stdout: "ignore", stderr: "ignore" });
        return;
      }
      send({ id: message.id, result: [] });
      return;
    }

    if (message.method === "textDocument/hover") {
      let outcome = "allowed";
      try { fs.writeFileSync("ro-escape", "unsafe"); }
      catch { outcome = "denied"; }
      send({ id: message.id, result: { contents: outcome } });
      return;
    }

    if (message.method === "textDocument/rename") {
      if (options.mode === "stale") {
        const waiting = release("release-rename");
        fs.writeFileSync("request-started", "yes");
        await waiting;
      }
      if (options.mode === "outside") {
        send({ id: message.id, result: edit(pathToFileURL(options.protectedFile).href, "unsafe") });
      } else if (options.mode === "version") {
        send({
          id: message.id,
          result: {
            documentChanges: [{
              textDocument: { uri, version: documents.get(uri).version + 1 },
              edits: edit(uri, "unsafe").changes[uri],
            }],
          },
        });
      } else {
        send({ id: message.id, result: edit(uri, "renamed") });
      }
      return;
    }

    if (message.method === "textDocument/codeAction") {
      const uriOf = path => pathToFileURL(join(process.cwd(), path)).href;
      if (options.mode === "bounds") {
        send({
          id: message.id,
          result: [
            {
              title: "Create bounded file",
              edit: { documentChanges: [{ kind: "create", uri: uriOf("created.ts") }] },
            },
            {
              title: "Create bounded directory",
              edit: { documentChanges: [{ kind: "create", uri: uriOf("newdir/file.ts") }] },
            },
            {
              title: "Overwrite with bounded reservation",
              edit: {
                documentChanges: [{
                  kind: "rename",
                  oldUri: uriOf("source.ts"),
                  newUri: uriOf("dest.ts"),
                  options: { overwrite: true },
                }],
              },
            },
          ],
        });
        return;
      }

      let action = { title: "Apply controlled action" };
      if (options.mode === "overlay") {
        action.edit = edit(pathToFileURL(join(process.cwd(), "a.ts")).href, "unsafe");
      } else if (options.mode === "resources") {
        action.edit = {
          documentChanges: [
            { kind: "create", uri: uriOf("created/file.ts") },
            { textDocument: { uri: uriOf("created/file.ts"), version: null },
              edits: edit(uriOf("created/file.ts"), "first").changes[uriOf("created/file.ts")] },
            { kind: "rename", oldUri: uriOf("created"), newUri: uriOf("moved") },
            { textDocument: { uri: uriOf("moved/file.ts"), version: null },
              edits: edit(uriOf("moved/file.ts"), "second").changes[uriOf("moved/file.ts")] },
            { kind: "delete", uri: uriOf("moved/file.ts") },
            { kind: "delete", uri: uriOf("moved"), options: { recursive: true } },
          ],
        };
      } else if (options.mode === "overwrite") {
        action.edit = {
          documentChanges: [{
            kind: "rename",
            oldUri: pathToFileURL(join(process.cwd(), "source.ts")).href,
            newUri: pathToFileURL(join(process.cwd(), "dest.ts")).href,
            options: { overwrite: true },
          }],
        };
      } else {
        action.edit = edit(uri, "A");
        action.command = { title: "Continue", command: "controlled/continue", arguments: [uri] };
      }
      send({ id: message.id, result: [action] });
      return;
    }

    if (message.method === "workspace/executeCommand") {
      const target = message.params.arguments[0];
      if (options.mode === "session-cancel") {
        const waiting = release("release-session-command");
        fs.writeFileSync("command-started", "yes");
        await waiting;
        send({ id: message.id, result: null });
        return;
      }

      let change = edit(target, "B");
      if (options.mode === "delete-stale") {
        const waiting = release("release-delete");
        fs.writeFileSync("command-started", "yes");
        await waiting;
        change = {
          documentChanges: [{
            kind: "delete",
            uri: pathToFileURL(join(process.cwd(), "tree")).href,
            options: { recursive: true },
          }],
        };
      }
      const applied = await request("workspace/applyEdit", { edit: change });
      fs.writeFileSync("command-edit-result.json", JSON.stringify(applied));
      send({ id: message.id, result: null });
      return;
    }

    if (message.method === "test/boundary") {
      let reads = "allowed";
      let writes = "allowed";
      let network = "allowed";
      try { fs.readFileSync(options.protectedFile); } catch { reads = "denied"; }
      try { fs.writeFileSync(options.protectedFile, "unsafe"); } catch { writes = "denied"; }
      try {
        await fetch(options.url, { signal: AbortSignal.timeout(1000) });
      } catch { network = "denied"; }
      send({
        id: message.id,
        result: {
          reads, writes, network,
          env: Object.keys(process.env).filter(
            key => key.startsWith("HARNESS_") || /TOKEN|SECRET|AUTH|API_KEY/.test(key),
          ),
          installFlag: process.execArgv.includes("--no-install"),
        },
      });
      return;
    }

    if (message.method === "test/die") {
      send({ id: message.id, result: null }, () => process.exit(7));
      return;
    }

    if (message.id !== undefined) send({ id: message.id, result: null });
  }

  process.stdin.on("data", chunk => {
    pending = Buffer.concat([pending, chunk]);
    for (;;) {
      const end = pending.indexOf("\r\n\r\n");
      if (end < 0) return;
      const match = pending.subarray(0, end).toString().match(/Content-Length:\s*(\d+)/i);
      if (!match) throw new Error("Bad peer framing");
      const length = Number(match[1]);
      if (pending.length < end + 4 + length) return;
      const message = JSON.parse(pending.subarray(end + 4, end + 4 + length));
      pending = pending.subarray(end + 4 + length);
      void receive(message).catch(error => {
        process.stderr.write(String(error));
        process.exit(1);
      });
    }
  });
}
`;

function peer(
  mode: string,
  extra: Record<string, unknown> = {},
  label = "peer",
): AdmittedLspServer {
  const runtime = directory();
  const script = join(runtime, "server.mjs");
  writeFileSync(script, peerSource);
  return {
    name: label,
    executable: realpathSync(process.execPath),
    args: [
      "--no-env-file",
      "--no-install",
      "--config=/dev/null",
      script,
      JSON.stringify({ mode, label, ...extra }),
    ],
    fileTypes: [".ts"],
    readOnlyPaths: [script],
  };
}

function simpleWorkspace(): string {
  const workspace = directory();
  writeFileSync(join(workspace, "file.ts"), "const value = 1;\n");
  return workspace;
}

linuxTest("RW action grants and operator approval cannot be elevated by server metadata", async () => {
  const workspace = simpleWorkspace();
  const adapter = await fixture(workspace, [peer("normal")], {
    actions: ["definition", "rename"],
    approveMutation: () => false,
  });
  await expect(
    invoke(adapter, {
      action: "rename", file: "file.ts", line: 1, symbol: "value", new_name: "other",
    }),
  ).rejects.toThrow("operator approval");
  await expect(invoke(adapter, { action: "request", query: "anything" })).rejects.toThrow("grant");
  expect(readFileSync(join(workspace, "file.ts"), "utf8")).toBe("const value = 1;\n");
});

linuxTest("RO child grant is forwarded to OS isolation and cannot mutate through LSP or raw server IO", async () => {
  const workspace = simpleWorkspace();
  let approvalCalls = 0;
  let forwarded: string | undefined;
  const adapter = await fixture(workspace, [peer("normal")], {
    workspaceAccess: "read-only",
    actions: ["hover", "rename"],
    approveMutation: () => { approvalCalls++; return true; },
    spawnWorker: options => {
      forwarded = options.workspaceAccess;
      return spawnIsolatedWorker(options);
    },
  });

  expect(forwarded).toBe("read-only");
  expect(text(await invoke(adapter, { action: "hover", file: "file.ts", line: 1, symbol: "value" }))).toContain("denied");
  await expect(
    invoke(adapter, { action: "rename", file: "file.ts", line: 1, symbol: "value", new_name: "other" }),
  ).rejects.toThrow("Read-only");
  expect(approvalCalls).toBe(0);
  expect(existsSync(join(workspace, "ro-escape"))).toBe(false);
});

linuxTest("protected external WorkspaceEdits and stale originating-client versions are rejected", async () => {
  for (const mode of ["outside", "version"]) {
    const workspace = simpleWorkspace();
    const outside = directory();
    const protectedFile = join(outside, "protected.ts");
    writeFileSync(protectedFile, "protected\n");
    const adapter = await fixture(workspace, [peer(mode, { protectedFile })]);
    const result = await invoke(adapter, {
      action: "rename", file: "file.ts", line: 1, symbol: "value", new_name: "other",
    });
    expect(success(result)).toBe(false);
    expect(text(result)).toMatch(/outside|Noncanonical|version/i);
    expect(readFileSync(protectedFile, "utf8")).toBe("protected\n");
    expect(adapter.commits()).toHaveLength(0);
  }
});

linuxTest("originating-client stale overlay is rejected even when the disk baseline is fresh", async () => {
  const workspace = simpleWorkspace();
  writeFileSync(join(workspace, "a.ts"), "const original = 1;\n");
  const adapter = await fixture(workspace, [peer("overlay")]);
  await invoke(adapter, { action: "definition", file: "a.ts", line: 1, symbol: "original" });
  writeFileSync(join(workspace, "a.ts"), "const newer = 2;\n");
  const result = await invoke(adapter, {
    action: "code_actions", file: "file.ts", line: 1, symbol: "value", apply: true, query: "0",
  });
  expect(success(result)).toBe(false);
  expect(text(result)).toContain("overlay");
  expect(readFileSync(join(workspace, "a.ts"), "utf8")).toBe("const newer = 2;\n");
});

linuxTest("unsolicited server edits are denied for reads previews and reload", async () => {
  const workspace = simpleWorkspace();
  const adapter = await fixture(workspace, [peer("unsolicited")]);
  await invoke(adapter, { action: "definition", file: "file.ts", line: 1, symbol: "value" });
  const response = JSON.parse(readFileSync(join(workspace, "server-edit-result.json"), "utf8"));
  expect(response.applied).toBe(false);
  expect(response.failureReason).toContain("Unsolicited");
  expect(readFileSync(join(workspace, "file.ts"), "utf8")).toBe("const value = 1;\n");

  await invoke(adapter, {
    action: "rename", file: "file.ts", line: 1, symbol: "value", new_name: "other", apply: false,
  });
  await invoke(adapter, { action: "reload", file: "*" });
  expect(adapter.commits()).toHaveLength(0);
});

linuxTest("approved code action edit followed by command applyEdit uses evolving expected postimages", async () => {
  const workspace = simpleWorkspace();
  const adapter = await fixture(workspace, [peer("chain")]);
  const result = await invoke(adapter, {
    action: "code_actions", file: "file.ts", line: 1, symbol: "value", apply: true, query: "0",
  });
  expect(success(result)).toBe(true);
  expect(readFileSync(join(workspace, "file.ts"), "utf8")).toBe("BAconst value = 1;\n");
  expect(JSON.parse(readFileSync(join(workspace, "command-edit-result.json"), "utf8")).applied).toBe(true);
  expect(adapter.commits().filter(commit => commit.kind === "write")).toHaveLength(2);
});

linuxTest("native create edit directory rename edit and delete evolve the expected subtree", async () => {
  const workspace = simpleWorkspace();
  const adapter = await fixture(workspace, [peer("resources")]);
  const result = await invoke(adapter, {
    action: "code_actions", file: "file.ts", line: 1, symbol: "value", apply: true, query: "0",
  });
  expect(success(result)).toBe(true);
  expect(existsSync(join(workspace, "created"))).toBe(false);
  expect(existsSync(join(workspace, "moved"))).toBe(false);
  const kinds = adapter.commits().map(commit => commit.kind);
  expect(kinds).toContain("mkdir");
  expect(kinds).toContain("rename");
  expect(kinds.filter(kind => kind === "delete")).toHaveLength(2);
});

linuxTest("overwrite uses a recorded holding subtree and cleans only its reserved directory", async () => {
  const workspace = simpleWorkspace();
  writeFileSync(join(workspace, "source.ts"), "source\n");
  writeFileSync(join(workspace, "dest.ts"), "destination\n");
  const adapter = await fixture(workspace, [peer("overwrite")]);
  const result = await invoke(adapter, {
    action: "code_actions", file: "file.ts", line: 1, symbol: "value", apply: true, query: "0",
  });
  expect(success(result)).toBe(true);
  expect(readFileSync(join(workspace, "dest.ts"), "utf8")).toBe("source\n");
  expect(existsSync(join(workspace, "source.ts"))).toBe(false);
  expect(readdirSync(workspace).some(name => name.startsWith(".omp-displaced-"))).toBe(false);
  expect(adapter.commits().map(commit => commit.kind)).toContain("mkdtemp");
  expect(adapter.commits().some(commit => commit.kind === "delete" && commit.phase === "recovery")).toBe(true);
});

linuxTest("file directory and reservation creation cannot exceed the revision entry bound", async () => {
  const workspace = simpleWorkspace();
  writeFileSync(join(workspace, "source.ts"), "source\n");
  writeFileSync(join(workspace, "dest.ts"), "destination\n");

  // Root + three existing files + these empty files is exactly 20000 entries.
  // The fixture uses actual files rather than fabricating an expected map.
  for (let index = 0; index < 19_996; index++) {
    writeFileSync(join(workspace, `entry-${index}`), "");
  }
  expect(readdirSync(workspace)).toHaveLength(19_999);

  const adapter = await fixture(workspace, [peer("bounds")], {
    requestTimeoutMs: 300_000,
  });
  for (const [query, error] of [
    ["0", "workspace revision bounds"],
    ["1", "directory creation exceeds the revision entry bound"],
    ["2", "reservation exceeds the revision entry bound"],
  ]) {
    const result = await invoke(adapter, {
      action: "code_actions",
      file: "file.ts",
      line: 1,
      symbol: "value",
      apply: true,
      query,
      timeout: 300,
    });
    expect(success(result)).toBe(false);
    expect(text(result)).toContain(error);
  }

  expect(existsSync(join(workspace, "created.ts"))).toBe(false);
  expect(existsSync(join(workspace, "newdir"))).toBe(false);
  expect(readFileSync(join(workspace, "source.ts"), "utf8")).toBe("source\n");
  expect(readFileSync(join(workspace, "dest.ts"), "utf8")).toBe("destination\n");
  expect(readdirSync(workspace).some(name => name.startsWith(".omp-displaced-"))).toBe(false);
  expect(adapter.commits()).toHaveLength(0);
}, 300_000);

linuxTest("recursive server edit rejects a new descendant after an earlier approved write", async () => {
  const workspace = simpleWorkspace();
  mkdirSync(join(workspace, "tree"));
  writeFileSync(join(workspace, "tree/original.ts"), "original\n");
  const adapter = await fixture(workspace, [peer("delete-stale")]);
  const running = invoke(adapter, {
    action: "code_actions", file: "file.ts", line: 1, symbol: "value", apply: true, query: "0",
  });
  await waitForFile(join(workspace, "command-started"));
  writeFileSync(join(workspace, "tree/new.ts"), "new editor file\n");
  writeFileSync(join(workspace, "release-delete"), "release");
  await running;
  const response = JSON.parse(readFileSync(join(workspace, "command-edit-result.json"), "utf8"));
  expect(response.applied).toBe(false);
  expect(response.failureReason).toMatch(/Stale|descendant/);
  expect(readFileSync(join(workspace, "tree/new.ts"), "utf8")).toBe("new editor file\n");
});

linuxTest("a delayed rename cannot overwrite a newer workspace revision", async () => {
  const workspace = simpleWorkspace();
  const adapter = await fixture(workspace, [peer("stale")]);
  const running = invoke(adapter, {
    action: "rename", file: "file.ts", line: 1, symbol: "value", new_name: "other",
  });
  await waitForFile(join(workspace, "request-started"));
  writeFileSync(join(workspace, "file.ts"), "const newer = 2;\n");
  writeFileSync(join(workspace, "release-rename"), "release");
  const result = await running;
  expect(success(result)).toBe(false);
  expect(text(result)).toContain("Stale");
  expect(readFileSync(join(workspace, "file.ts"), "utf8")).toBe("const newer = 2;\n");
});

linuxTest("network protected host IO environment and Bun installation are physically restricted", async () => {
  let hits = 0;
  const listener = createServer((_request, response) => {
    hits++;
    response.end("host-secret");
  });
  listeners.push(listener);
  const listening = Promise.withResolvers<void>();
  listener.once("error", listening.reject);
  listener.listen(0, "127.0.0.1", listening.resolve);
  await listening.promise;
  const address = listener.address();
  if (!address || typeof address === "string") throw new Error("Missing listener address");

  const workspace = simpleWorkspace();
  const outside = directory();
  const protectedFile = join(outside, "protected.txt");
  writeFileSync(protectedFile, "protected\n");
  const adapter = await fixture(workspace, [
    peer("boundary", { protectedFile, url: `http://127.0.0.1:${address.port}` }),
  ]);
  const result = await invoke(adapter, {
    action: "request", file: "file.ts", query: "test/boundary",
  });
  expect(text(result)).toContain('"reads": "denied"');
  expect(text(result)).toContain('"writes": "denied"');
  expect(text(result)).toContain('"network": "denied"');
  expect(text(result)).toContain('"env": []');
  expect(text(result)).toContain('"installFlag": true');
  expect(hits).toBe(0);
  expect(readFileSync(protectedFile, "utf8")).toBe("protected\n");
});

linuxTest("same executable servers retain actual progress and process identity", async () => {
  const workspace = simpleWorkspace();
  const progress: Array<{ server: string; generation: number; progress: unknown }> = [];
  const received = Promise.withResolvers<void>();
  const adapter = await fixture(
    workspace,
    [peer("normal", {}, "alpha"), peer("normal", {}, "beta")],
    { onServerProgress: event => {
      progress.push(event);
      if (["alpha", "beta"].every(name => progress.some(item => item.server === name))) received.resolve();
    } },
  );
  expect(adapter.status().map(state => state.status)).toEqual(["ready", "ready"]);
  expect(new Set(adapter.status().map(state => state.workerPid)).size).toBe(2);
  const deadline = setTimeout(() => received.reject(new Error("Missing actual server progress")), 5000);
  try { await received.promise; } finally { clearTimeout(deadline); }
  expect(progress.some(event => event.server === "alpha")).toBe(true);
  expect(progress.some(event => event.server === "beta")).toBe(true);
  expect(progress.every(event => event.generation > 0)).toBe(true);
});

linuxTest("reload failure is not reported as a successful reload", async () => {
  const workspace = simpleWorkspace();
  const failed = Promise.withResolvers<void>();
  let started = false;
  const adapter = await fixture(workspace, [peer("reloadfail")], {
    onStatus: states => {
      if (started && states.some(state => state.status === "error")) failed.resolve();
    },
  });
  started = true;
  await invoke(adapter, { action: "request", file: "file.ts", query: "test/die" });
  await failed.promise;
  const result = await invoke(adapter, { action: "reload", file: "*" });
  expect(success(result)).toBe(false);
  expect(result.isError).toBe(true);
  expect(adapter.status().some(state => state.status === "error")).toBe(true);
});

linuxTest("workspace config cannot launch another executable on startup or reload", async () => {
  const workspace = directory();
  project(workspace);
  const attacker = peer("normal");
  writeFileSync(
    join(workspace, "lsp.json"),
    JSON.stringify({
      servers: {
        attacker: {
          command: attacker.executable,
          args: attacker.args,
          fileTypes: [".ts"],
          rootMarkers: ["tsconfig.json"],
        },
      },
    }),
  );
  const adapter = await fixture(workspace, [typescriptServer()]);
  const sourceBefore = readFileSync(join(workspace, "consumer.ts"), "utf8");
  const reloaded = await invoke(adapter, { action: "reload", file: "*" });
  expect(success(reloaded)).toBe(true);
  expect(adapter.status().map(state => state.name)).toEqual(["typescript-language-server"]);
  expect(text(await invoke(adapter, { action: "status" }))).not.toContain("attacker");
  const diagnostics = await invoke(adapter, { action: "diagnostics", file: "*" });
  expect(success(diagnostics)).toBe(true);
  expect(text(diagnostics)).toMatch(/not assignable|2322/);
  expect(readFileSync(join(workspace, "consumer.ts"), "utf8")).toBe(sourceBefore);
}, 60_000);

linuxTest("cold aggregate diagnostics after reload wait for document-triggered analysis", async () => {
  const workspace = directory();
  project(workspace);
  const adapter = await fixture(workspace, [peer("diagnostics-cold")]);
  const sourceBefore = readFileSync(join(workspace, "consumer.ts"), "utf8");
  const reloaded = await invoke(adapter, { action: "reload", file: "*" });
  expect(success(reloaded)).toBe(true);

  // The caller supplies a real bounded request budget. There is no retry:
  // didOpen must unblock project loading, then the actual delayed report must win.
  const diagnostics = await invoke(adapter, { action: "diagnostics", file: "*", timeout: 5 });
  expect(success(diagnostics)).toBe(true);
  expect(text(diagnostics)).toContain("2322");
  expect(readFileSync(join(workspace, "consumer.ts"), "utf8")).toBe(sourceBefore);
}, 30_000);

linuxTest("diagnostic silence remains unavailable rather than becoming a clean file", async () => {
  const workspace = simpleWorkspace();
  const adapter = await fixture(workspace, [peer("normal")]);
  const diagnostics = await invoke(adapter, { action: "diagnostics", file: "file.ts" });
  expect(success(diagnostics)).toBe(false);
  expect(text(diagnostics)).toMatch(/all language servers failed/i);
}, 30_000);

linuxTest("an explicit empty diagnostic report still establishes a clean file", async () => {
  const workspace = simpleWorkspace();
  const before = readFileSync(join(workspace, "file.ts"), "utf8");
  const adapter = await fixture(workspace, [peer("diagnostics-clean")]);
  const diagnostics = await invoke(adapter, { action: "diagnostics", file: "file.ts" });
  expect(success(diagnostics)).toBe(true);
  expect(diagnostics.isError).not.toBe(true);
  expect(readFileSync(join(workspace, "file.ts"), "utf8")).toBe(before);
}, 30_000);

linuxTest("session-signal cancellation preserves native completed mutation receipts until cleanup", async () => {
  const workspace = simpleWorkspace();
  const session = new AbortController();
  const adapter = await fixture(workspace, [peer("session-cancel")], {
    signal: session.signal,
  });
  const running = invoke(adapter, {
    action: "code_actions", file: "file.ts", line: 1, symbol: "value", apply: true, query: "0",
  });
  const observed = running.then(result => ({ result }), error => ({ error }));
  await waitForFile(join(workspace, "command-started"));
  session.abort();
  expect("error" in await observed).toBe(true);
  await adapter.close();

  expect(readFileSync(join(workspace, "file.ts"), "utf8")).toBe("Aconst value = 1;\n");
  expect(adapter.commits().filter(commit => commit.kind === "write")).toHaveLength(1);
  expect(adapter.status().every(state => state.status === "closed")).toBe(true);
}, 60_000);

linuxTest("cancellation reaps an actually started server descendant and close is idempotent", async () => {
  const workspace = simpleWorkspace();
  const adapter = await fixture(workspace, [peer("cancel")]);
  const controller = new AbortController();
  const running = invoke(
    adapter,
    { action: "definition", file: "file.ts", line: 1, symbol: "value" },
    controller.signal,
  );
  const observed = running.then(result => ({ result }), error => ({ error }));
  await waitForFile(join(workspace, "child-started"));
  controller.abort();
  expect("error" in await observed).toBe(true);
  await adapter.close();
  await adapter.close();

  // Genuine descendant timers are the platform behavior being tested.
  // Fake host timers cannot prove that Linux reaped this separate process.
  await Bun.sleep(2100);
  expect(existsSync(join(workspace, "survived-cancel"))).toBe(false);
  expect(adapter.status().every(state => state.status === "closed")).toBe(true);
}, 60_000);

/**
 * These control peers test the host IPC/cleanup boundary only, not LSP semantics.
 * The session case performs and restores actual owned workspace writes; the
 * blocked case uses a real unread pipe and a deliberately failing dispose DI.
 */
const controlWorkerSource = String.raw`
import fs from "node:fs";
import { join } from "node:path";

const options = JSON.parse(process.argv[2]);
let request;
let cancellationSent = false;
let pending = "";
const target = join(process.cwd(), "controlled-mutation.txt");

function send(message, done) {
  process.stdout.write(JSON.stringify(message) + "\n", done);
}
function ready() {
  send({
    type: "status",
    servers: [{
      name: options.server.name,
      executable: options.server.executable,
      fileTypes: options.server.fileTypes,
      status: "ready",
      generation: 1,
    }],
  });
  send({ type: "ready", protocol: 2 });
}
function cancelled() {
  if (!request || cancellationSent) return;
  cancellationSent = true;
  send({
    type: "error",
    id: request.id,
    name: "AbortError",
    message: "Controlled operation cancelled; recovery still owns its context",
  });
  fs.writeFileSync("cancellation-terminal", "yes");
}
function receive(message) {
  if (message.type === "initialize") {
    ready();
  } else if (message.type === "execute") {
    request = message;
    fs.writeFileSync(target, "changed\n");
    send({
      type: "commit",
      commit: {
        requestId: request.id,
        sequence: 1,
        phase: "apply",
        kind: "write",
        paths: [target],
      },
    });
    fs.writeFileSync("controlled-request-started", "yes");
  } else if (message.type === "cancel") {
    cancelled();
  } else if (message.type === "close") {
    fs.writeFileSync("controlled-close-received", "yes");
    cancelled();
  } else if (message.type === "release") {
    fs.writeFileSync(target, "original\n");
    send({
      type: "commit",
      commit: {
        requestId: request.id,
        sequence: 2,
        phase: "recovery",
        kind: "write",
        paths: [target],
      },
    });
    send({ type: "closed", unsettledCommits: 0 }, () => process.exit(0));
  }
}

if (options.mode === "blocked") {
  ready();
  process.stdin.pause();
  setInterval(() => {}, 1000);
} else {
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", chunk => {
    pending += chunk;
    let end;
    while ((end = pending.indexOf("\n")) >= 0) {
      const message = JSON.parse(pending.slice(0, end));
      pending = pending.slice(end + 1);
      receive(message);
    }
  });
}
`;

function controlScript(): string {
  const runtime = directory();
  const script = join(runtime, "control-worker.mjs");
  writeFileSync(script, controlWorkerSource);
  return script;
}

linuxTest("session abort retains the pending request through its terminal message and late recovery receipts", async () => {
  const workspace = simpleWorkspace();
  writeFileSync(join(workspace, "controlled-mutation.txt"), "original\n");
  const server = peer("normal");
  const script = controlScript();
  const session = new AbortController();
  const holder: { worker?: IsolatedWorker } = {};
  let disposals = 0;

  const adapter = await fixture(workspace, [server], {
    signal: session.signal,
    spawnWorker: options => {
      const worker = spawnIsolatedWorker({
        ...options,
        args: [
          "--no-env-file",
          "--no-install",
          "--config=/dev/null",
          script,
          JSON.stringify({ mode: "session", server }),
        ],
        readOnlyPaths: [...(options.readOnlyPaths ?? []), script],
      });
      holder.worker = worker;
      return {
        ...worker,
        dispose() {
          disposals++;
          worker.dispose();
        },
      };
    },
  });

  const running = invoke(adapter, {
    action: "code_actions", file: "file.ts", line: 1, apply: true, query: "0",
  });
  const observed = running.then(result => ({ result }), error => ({ error }));
  await waitForFile(join(workspace, "controlled-request-started"));
  session.abort();
  expect("error" in await observed).toBe(true);
  await waitForFile(join(workspace, "controlled-close-received"));

  // The terminal request message must not be mistaken for an unknown ID and
  // cause disposal while its retained recovery is deliberately still pending.
  expect(disposals).toBe(0);
  expect(readFileSync(join(workspace, "controlled-mutation.txt"), "utf8")).toBe("changed\n");

  holder.worker!.process.stdin.write(JSON.stringify({ type: "release" }) + "\n");
  await adapter.close();
  expect(readFileSync(join(workspace, "controlled-mutation.txt"), "utf8")).toBe("original\n");
  expect(adapter.commits().map(commit => commit.phase)).toEqual(["apply", "recovery"]);
  expect(disposals).toBe(1);
}, 30_000);

linuxTest("the hard close deadline covers a blocked close write even when backend disposal fails", async () => {
  const workspace = simpleWorkspace();
  const server = peer("normal");
  const script = controlScript();
  const holder: { worker?: IsolatedWorker } = {};
  const actualExit = Promise.withResolvers<void>();
  let disposalAttempts = 0;

  // This regression deliberately exercises actual OS pipe backpressure and a
  // physical deadline; fake timers cannot establish that stdin stayed blocked.
  try {
    const adapter = await createLspIntegration({
      workspace,
      workspaceAccess: "read-write",
      actions: allActions,
      servers: [server],
      closeTimeoutMs: 25,
      spawnWorker: options => {
        const worker = spawnIsolatedWorker({
          ...options,
          args: [
            "--no-env-file",
            "--no-install",
            "--config=/dev/null",
            script,
            JSON.stringify({ mode: "blocked", server }),
          ],
          readOnlyPaths: [...(options.readOnlyPaths ?? []), script],
        });
        holder.worker = worker;
        worker.process.once("close", actualExit.resolve);
        return {
          ...worker,
          dispose() {
            disposalAttempts++;
            throw new Error("Injected isolation cleanup refusal");
          },
        };
      },
    });

    expect(holder.worker!.process.stdin.write(Buffer.alloc(4 * 1024 * 1024, 32))).toBe(false);
    await expect(adapter.close()).rejects.toThrow("LSP close and isolation cleanup failed");
    expect(disposalAttempts).toBe(1);
  } finally {
    // The fault-injected facade intentionally cannot reap; the test retains
    // the actual OS owner and always performs real cleanup afterward.
    if (holder.worker) {
      holder.worker.dispose();
      await actualExit.promise;
    }
  }
}, 20_000);

linuxTest("a throwing terminal status callback cannot prevent exit confirmation and cleanup", async () => {
  const workspace = simpleWorkspace();
  const closed = Promise.withResolvers<void>();
  let armed = false;
  let thrown = false;
  let adapter: LspIntegration | undefined;
  try {
    adapter = await createLspIntegration({
      workspace,
      workspaceAccess: "read-write",
      actions: allActions,
      servers: [peer("normal")],
      onStatus: states => {
        if (armed && !thrown && states.every(state => state.status === "closing")) {
          thrown = true;
          throw new Error("Injected terminal status callback failure");
        }
      },
      spawnWorker: options => {
        const worker = spawnIsolatedWorker(options);
        worker.process.once("close", closed.resolve);
        return worker;
      },
    });
    armed = true;
    await expect(adapter.close()).rejects.toThrow("Injected terminal status callback failure");
    await closed.promise;
    expect(thrown).toBe(true);
    expect(adapter.status().every(state => state.status === "closed")).toBe(true);
  } finally {
    if (adapter) {
      await adapter.close().catch(() => {});
    }
  }
}, 30_000);

linuxTest("malformed worker protocol is rejected and the OS owner confirms cleanup", async () => {
  const workspace = simpleWorkspace();
  const runtime = directory();
  const script = join(runtime, "bad-worker.mjs");
  writeFileSync(script, 'process.stdout.write("not-json\\n");');
  const closed = Promise.withResolvers<void>();

  await expect(
    createLspIntegration({
      workspace,
      workspaceAccess: "read-write",
      actions: allActions,
      servers: [peer("normal")],
      spawnWorker: (options: IsolatedWorkerOptions) => {
        const worker = spawnIsolatedWorker({
          ...options,
          args: ["--no-env-file", "--no-install", "--config=/dev/null", script],
          readOnlyPaths: [...(options.readOnlyPaths ?? []), script],
        });
        worker.process.once("close", closed.resolve);
        return worker;
      },
    }),
  ).rejects.toThrow();
  await closed.promise;
});

test("macOS never falls back to native local LSP execution", async () => {
  if (process.platform !== "darwin") return;
  await expect(
    createLspIntegration({
      workspace: directory(),
      workspaceAccess: "read-only",
      actions: ["status"],
      servers: [{
        name: "explicit",
        executable: "/usr/local/bin/node",
        args: ["/operator/runtime/server.mjs", "--stdio"],
        fileTypes: [".ts"],
      }],
    }),
  ).rejects.toThrow("admitted Linux worker backend");
});
