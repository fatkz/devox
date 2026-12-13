import { createHash } from "node:crypto";
import {
  accessSync, closeSync, constants, fstatSync, lstatSync, openSync,
  readFileSync, readlinkSync, readSync, readdirSync, realpathSync,
} from "node:fs";
import { basename, isAbsolute, join, relative, resolve, sep } from "node:path";
import { inside, ROOT, STATE, sha256 } from "./paths";
import {
  absoluteRuntimePath, boundedInteger, exactKeys, jsonObject,
  registeredServerName, stableJson, WORKER_BOOTSTRAPS, WORKER_PREFIX,
  type IntegrationRuntimeMetadata, type RegisteredMCPMetadata,
  type RegisteredMCPServer, type RemoteLaunch, type RuntimeControlRequest,
} from "./integration-runtime";
import {
  installedRuntimePackage, workspaceRuntimePaths,
  type InstalledRuntimePackage,
} from "./runtime-paths";
import type { AdmittedLspServer } from "./lsp-policy";
import type { IsolatedWorkerOptions } from "./worker-isolation";

interface PackagePin {
  name: string;
  version: string;
}

interface MCPRegistration {
  name: string;
  command?: string;
  package?: PackagePin & { bin: string };
  args: string[];
  packages: PackagePin[];
  runtimeFiles: string[];
  timeoutMs: number;
}

interface LinuxIntegrationConfig {
  workspace: string;
  node: string;
  typescript: boolean;
  mcp: MCPRegistration[];
  revision: string;
}

export interface PreparedRemoteWorker {
  options: IsolatedWorkerOptions;
  expectedLspServers?: AdmittedLspServer[];
}

function within(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel === "" || rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

function regularRuntimeFile(value: string): string {
  const path = realpathSync(value);
  if (!lstatSync(path).isFile()) throw new Error("Admitted runtime path must be a regular file");
  if (path.split(sep).some(
    part => /^\.(?:ssh|aws|azure|config|omp|gnupg|mozilla|cache)$/.test(part),
  ) || /(^|\/)(?:\.env(?:\.[^/]*)?|auth\.json|credentials(?:\.[^/]*)?|id_(?:rsa|ed25519|ecdsa)|[^/]*\.(?:sqlite|db))$/i.test(path)) {
    throw new Error("Credential and corpus files are not runtime mounts");
  }

  const bootstraps = [
    ...Object.values(WORKER_BOOTSTRAPS),
    "lsp-policy.ts",
    "browser-cdp.ts",
  ];
  if (within(ROOT, path) &&
      !within(join(ROOT, "harness/node_modules"), path) &&
      !bootstraps.some(name => path === join(ROOT, "harness/src", name))) {
    throw new Error("Runtime file exposes private application data");
  }
  return path;
}

function executable(value: string): string {
  const path = regularRuntimeFile(value);
  accessSync(path, constants.X_OK);
  if (/^(?:npx|npm|pnpm|yarn|bunx)$/.test(basename(path))) {
    throw new Error("Package-manager launch is not an admitted stdio runtime");
  }
  return path;
}

function packagePins(value: unknown): PackagePin[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > 64) throw new Error("Invalid runtime package pins");
  return value.map(value => {
    const pin = jsonObject(value, "runtime package pin");
    exactKeys(pin, ["name", "version"], "runtime package pin");
    if (typeof pin.name !== "string" ||
        !/^(?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+$/.test(pin.name) ||
        typeof pin.version !== "string" ||
        !/^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/.test(pin.version)) {
      throw new Error("Runtime packages require exact version pins");
    }
    return { name: pin.name, version: pin.version };
  });
}

function protectedConfig(): LinuxIntegrationConfig {
  const registrationDirectory = inside(join(STATE, "integrations"));
  const path = inside(join(registrationDirectory, "linux.json"));
  const uid = process.getuid?.();
  for (const value of [STATE, registrationDirectory]) {
    const stat = lstatSync(value);
    if (!stat.isDirectory() || stat.isSymbolicLink() ||
        stat.uid !== uid || (stat.mode & 0o022) !== 0) {
      throw new Error("Integration registration directory is not operator-protected");
    }
  }

  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  let text: string;
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.uid !== uid || stat.nlink !== 1 ||
        (stat.mode & 0o077) !== 0 || stat.size > 64 * 1024) {
      throw new Error("Integration registration must be a private bounded regular file");
    }
    text = readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }

  const raw = jsonObject(JSON.parse(text), "Linux integration registration");
  exactKeys(
    raw,
    ["schemaVersion", "workspace", "node", "typescript", "mcp"],
    "Linux integration registration",
  );
  if (raw.schemaVersion !== 1 || typeof raw.typescript !== "boolean" ||
      typeof raw.workspace !== "string") {
    throw new Error("Unsupported Linux integration registration");
  }
  const workspace = inside(raw.workspace);
  const workspaceRoot = join(ROOT, "harness/workspaces");
  if (workspace === workspaceRoot || !within(workspaceRoot, workspace) ||
      realpathSync(workspace) !== workspace || !lstatSync(workspace).isDirectory()) {
    throw new Error("Registered workspace is outside the deployment workspace root");
  }
  const node = executable(absoluteRuntimePath(raw.node, "registered Node executable"));
  if (!Array.isArray(raw.mcp) || raw.mcp.length > 16) {
    throw new Error("Invalid private MCP registration list");
  }

  const names = new Set<string>();
  const mcp = raw.mcp.map(value => {
    const entry = jsonObject(value, "private MCP registration");
    const allowed = [
      "name", "command", "package", "args", "packages", "runtimeFiles", "timeoutMs",
    ];
    if (Object.keys(entry).some(key => !allowed.includes(key))) {
      throw new Error("Unsupported private MCP registration field");
    }
    const name = registeredServerName(entry.name);
    if (names.has(name)) throw new Error("Duplicate private MCP registration");
    names.add(name);
    if ((entry.command === undefined) === (entry.package === undefined)) {
      throw new Error("Register exactly one MCP command or Node package");
    }
    if (!Array.isArray(entry.args) || entry.args.length > 128 ||
        entry.args.some(argument => typeof argument !== "string" ||
          argument.length > 8192 || /[\x00-\x1f\x7f]/.test(argument))) {
      throw new Error("Invalid private MCP arguments");
    }
    const files = entry.runtimeFiles ?? [];
    if (!Array.isArray(files) || files.length > 64 ||
        files.some(value => typeof value !== "string")) {
      throw new Error("Invalid private runtime file list");
    }

    const registration: MCPRegistration = {
      name,
      args: [...entry.args] as string[],
      packages: packagePins(entry.packages),
      runtimeFiles: files as string[],
      timeoutMs: boundedInteger(entry.timeoutMs ?? 30_000, 1, 120_000, "MCP timeout"),
    };
    if (entry.package !== undefined) {
      const pkg = jsonObject(entry.package, "registered Node package");
      exactKeys(pkg, ["name", "version", "bin"], "registered Node package");
      const [pin] = packagePins([{ name: pkg.name, version: pkg.version }]);
      if (typeof pkg.bin !== "string" || !pkg.bin || pkg.bin.length > 128) {
        throw new Error("Missing registered package binary name");
      }
      registration.package = { ...pin!, bin: pkg.bin };
    } else {
      registration.command = absoluteRuntimePath(entry.command, "registered MCP command");
    }
    return registration;
  });

  return { workspace, node, typescript: raw.typescript, mcp, revision: sha256(text) };
}

function assertScope(
  config: LinuxIntegrationConfig,
  workspace: string,
  guestWorkspace: string,
): void {
  if (workspace !== config.workspace) {
    throw new Error("Worker workspace does not match private registration");
  }
  absoluteRuntimePath(guestWorkspace, "logical guest workspace");
}

function pinnedPackage(pin: PackagePin): InstalledRuntimePackage {
  const installed = installedRuntimePackage(pin.name);
  if (installed.version !== pin.version) {
    throw new Error(
      `Runtime prerequisite: ${pin.name}@${pin.version} is required; found ${installed.version}`,
    );
  }
  return installed;
}

function packageBinary(pkg: InstalledRuntimePackage, name: string): string {
  const bin = typeof pkg.manifest.bin === "string"
    ? pkg.manifest.bin
    : pkg.manifest.bin?.[name];
  if (typeof bin !== "string") {
    throw new Error(`Installed ${pkg.name} does not declare binary ${name}`);
  }
  const path = regularRuntimeFile(resolve(pkg.root, bin));
  if (!within(pkg.root, path)) throw new Error("Package binary escapes its admitted subtree");
  return path;
}

function lspServers(config: LinuxIntegrationConfig): AdmittedLspServer[] {
  if (!config.typescript) return [];
  const tls = pinnedPackage({ name: "typescript-language-server", version: "6.0.2" });
  const ts = pinnedPackage({ name: "typescript", version: "6.0.3" });
  const tsserver = regularRuntimeFile(join(ts.root, "lib/tsserver.js"));
  return [{
    name: "typescript-language-server",
    executable: config.node,
    args: [packageBinary(tls, "typescript-language-server"), "--stdio"],
    fileTypes: [".ts", ".tsx", ".js", ".jsx"],
    initOptions: {
      tsserver: { path: tsserver },
      disableAutomaticTypingAcquisition: true,
    },
    readOnlyPaths: workspaceRuntimePaths(["typescript-language-server", "typescript"]),
  }];
}

/** Hash real executable/bootstrap/runtime contents, never server claims. */
export function fingerprintLaunch(
  server: RegisteredMCPServer,
  workspace: string,
  guestWorkspace: string,
  registrationRevision: string,
): string {
  const digest = createHash("sha256");
  digest.update(stableJson({ server, workspace, guestWorkspace, registrationRevision }));
  const roots = [...new Set([
    realpathSync(server.command),
    realpathSync(join(ROOT, "harness/src/mcp-worker-host.ts")),
    ...(server.runtimePaths ?? []).map(path => realpathSync(path)),
  ])].sort();

  const buffer = Buffer.allocUnsafe(64 * 1024);
  let bytes = 0;
  let entries = 0;
  const visit = (path: string): void => {
    if (++entries > 50_000) throw new Error("MCP runtime fingerprint exceeds its entry bound");
    const stat = lstatSync(path);
    digest.update(stableJson({
      path, size: stat.size, mode: stat.mode & 0o777,
      kind: stat.isSymbolicLink() ? "symlink" : stat.isDirectory() ? "directory" : "file",
    }));
    if (stat.isSymbolicLink()) {
      const target = realpathSync(path);
      if (!roots.some(root => within(root, target))) {
        throw new Error("Runtime symlink escapes the admitted closure");
      }
      digest.update(readlinkSync(path));
      return;
    }
    if (stat.isDirectory()) {
      for (const name of readdirSync(path).sort()) visit(join(path, name));
      return;
    }
    if (!stat.isFile()) throw new Error("Special files are not runtime code");
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      let count: number;
      while ((count = readSync(fd, buffer)) > 0) {
        bytes += count;
        if (bytes > 512 * 1024 * 1024) {
          throw new Error("MCP runtime fingerprint exceeds 512 MiB");
        }
        digest.update(buffer.subarray(0, count));
      }
    } finally {
      closeSync(fd);
    }
  };
  for (const root of roots) visit(root);
  return digest.digest("hex");
}

function registeredMCP(
  config: LinuxIntegrationConfig,
  guestWorkspace: string,
  name: string,
): RegisteredMCPMetadata {
  const registration = config.mcp.find(server => server.name === name);
  if (!registration) throw new Error("Unknown private MCP registration");
  const packages = [...registration.packages];
  let command: string;
  let prefix: string[] = [];

  if (registration.package) {
    const installed = pinnedPackage(registration.package);
    packages.push(registration.package);
    command = config.node;
    prefix = [packageBinary(installed, registration.package.bin)];
  } else {
    command = executable(registration.command!);
    if (basename(command) === "bun") prefix = [...WORKER_PREFIX];
  }
  for (const pin of packages) pinnedPackage(pin);
  const runtimePaths = [...new Set([
    ...workspaceRuntimePaths(packages.map(pin => pin.name)),
    ...registration.runtimeFiles.map(regularRuntimeFile),
  ])];
  if (within(config.workspace, command) ||
      runtimePaths.some(path => within(config.workspace, path) || within(path, config.workspace))) {
    throw new Error("Registered MCP runtime overlaps the workspace");
  }

  const server: RegisteredMCPServer = {
    name,
    type: "stdio",
    command,
    args: [
      ...prefix,
      ...registration.args.map(argument =>
        argument === "$WORKSPACE" ? guestWorkspace : argument),
    ],
    runtimePaths,
    timeoutMs: registration.timeoutMs,
  };
  return {
    server,
    commandDigest: fingerprintLaunch(
      server, config.workspace, guestWorkspace, config.revision,
    ),
  };
}

export function integrationRuntimeMetadata(
  request: RuntimeControlRequest,
): IntegrationRuntimeMetadata | RegisteredMCPMetadata {
  if (process.platform !== "linux") {
    throw new Error("Integration runtime authority requires Linux");
  }
  const config = protectedConfig();
  assertScope(config, request.workspace, request.guestWorkspace);
  if (request.op === "fingerprint") {
    return registeredMCP(config, request.guestWorkspace, request.serverName);
  }

  const digest = createHash("sha256");
  const fd = openSync(config.node, constants.O_RDONLY | constants.O_NOFOLLOW);
  const buffer = Buffer.allocUnsafe(64 * 1024);
  let bytes = 0;
  try {
    let count: number;
    while ((count = readSync(fd, buffer)) > 0) {
      bytes += count;
      if (bytes > 512 * 1024 * 1024) throw new Error("Node executable exceeds its hash bound");
      digest.update(buffer.subarray(0, count));
    }
  } finally {
    closeSync(fd);
  }
  return {
    schemaVersion: 1,
    platform: "linux",
    projectRoot: ROOT,
    workspace: config.workspace,
    guestWorkspace: request.guestWorkspace,
    node: { executable: config.node, sha256: digest.digest("hex") },
    lspServers: lspServers(config),
    mcpServers: config.mcp.map(
      server => registeredMCP(config, request.guestWorkspace, server.name),
    ),
  };
}

export function prepareRemoteWorker(launch: RemoteLaunch): PreparedRemoteWorker {
  if (process.platform !== "linux") throw new Error("Managed workers require Linux");
  const config = protectedConfig();
  assertScope(config, launch.workspace, launch.guestWorkspace);
  const bun = realpathSync(process.execPath);
  const bootstrap = regularRuntimeFile(
    join(ROOT, "harness/src", WORKER_BOOTSTRAPS[launch.kind]),
  );
  const base: IsolatedWorkerOptions = {
    workspace: config.workspace,
    guestWorkspace: launch.guestWorkspace,
    workspaceAccess: launch.workspaceAccess,
    executable: bun,
    args: [],
    readOnlyPaths: [],
    env: {},
    timeoutMs: launch.timeoutMs,
    maxOutputBytes: launch.maxOutputBytes,
  };

  if (launch.kind === "workspace") {
    return { options: {
      ...base,
      args: [...WORKER_PREFIX, bootstrap, String(launch.maxMessageBytes)],
      readOnlyPaths: [bun, bootstrap, ...workspaceRuntimePaths()],
    } };
  }
  if (launch.kind === "browser") {
    executable("/usr/lib/chromium/chromium-headless-shell");
    return { options: {
      ...base,
      workspaceAccess: "read-only",
      args: [...WORKER_PREFIX, bootstrap, JSON.stringify(launch.limits)],
      readOnlyPaths: [
        bun, bootstrap, regularRuntimeFile(join(ROOT, "harness/src/browser-cdp.ts")),
      ],
    } };
  }
  if (launch.kind === "lsp") {
    const servers = lspServers(config);
    if (!servers.length) throw new Error("No private LSP server is registered");
    return {
      expectedLspServers: servers,
      options: {
        ...base,
        args: [...WORKER_PREFIX, bootstrap, String(launch.maxMessageBytes)],
        readOnlyPaths: [...new Set([
          bun, bootstrap,
          regularRuntimeFile(join(ROOT, "harness/src/lsp-policy.ts")),
          ...workspaceRuntimePaths(),
          ...servers.flatMap(server => [
            server.executable, ...(server.readOnlyPaths ?? []),
          ]),
        ])],
      },
    };
  }

  const registered = registeredMCP(config, launch.guestWorkspace, launch.serverName);
  if (registered.commandDigest !== launch.digest) {
    throw new Error("Registered MCP launch changed; new operator admission is required");
  }
  const server = registered.server;
  const payload = {
    schemaVersion: 1,
    command: server.command,
    args: [...(server.args ?? [])],
  };
  return { options: {
    ...base,
    args: [
      ...WORKER_PREFIX, bootstrap,
      Buffer.from(JSON.stringify(payload)).toString("base64url"),
    ],
    readOnlyPaths: [...new Set([
      bun, bootstrap, server.command, ...(server.runtimePaths ?? []),
    ])],
  } };
}
