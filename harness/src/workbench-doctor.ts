import {
  accessSync,
  constants,
  existsSync,
  lstatSync,
} from "node:fs";
import { join, relative, isAbsolute, sep } from "node:path";
import { spawnSync } from "node:child_process";
import {
  parseChatConfig,
  type ChatConfig,
} from "./chat-config";
import {
  inside,
  readProject,
  ROOT,
  STATE,
  sha256,
  directory,
} from "./paths";
import { options } from "./cli-options";
import {
  inspectWorkbenchRuntime,
} from "./workbench-runtime-check";
import {
  openReadOnlyProjectDatabase,
} from "./readonly-sqlite";
import {
  parseIntegrationRuntimeMetadata,
  type IntegrationRuntimeMetadata,
} from "./integration-runtime";

type Presence = boolean | "unknown";
type Fact = string | number | boolean | null | readonly string[];

export interface DoctorCheck {
  id: string;
  required: boolean;
  configured: Presence;
  present: Presence;
  exercised: boolean;
  status: "present" | "missing" | "blocked" | "unverified" | "not-configured";
  code: string;
  facts?: Readonly<Record<string, Fact>>;
}

export interface WorkbenchDoctorOptions {
  configPath?: string;
  dataConfigPath?: string;
  probeWorker?: boolean;
  verifyData?: boolean;
  controlPath?: string;
  signal?: AbortSignal;
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("invalid-metadata-object");
  }
  return value as Record<string, unknown>;
}

function count(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error("invalid-metadata-count");
  }
  return value;
}

function observed(
  id: string,
  present: Presence,
  code: string,
  facts: Record<string, Fact> = {},
  required = true,
  exercised = false,
): DoctorCheck {
  return {
    id,
    required,
    configured: true,
    present,
    exercised,
    status: present === "unknown" ? "unverified" :
      present ? "present" : "missing",
    code,
    facts,
  };
}

function blocked(
  id: string,
  code: string,
  required = true,
): DoctorCheck {
  return {
    id, required, configured: true, present: "unknown",
    exercised: false, status: "blocked", code,
  };
}

function executablePresent(path: string): boolean {
  try {
    if (!lstatSync(path).isFile()) return false;
    accessSync(path, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function protectedDirectory(path: string, privateMode: boolean): boolean {
  const stat = lstatSync(inside(path));
  return stat.isDirectory() &&
    !stat.isSymbolicLink() &&
    stat.uid === process.getuid?.() &&
    (stat.mode & (privateMode ? 0o077 : 0o022)) === 0;
}

function privateProfile(config: ChatConfig): {
  root: string;
  agentDir: string;
  authFile: string;
} {
  const root = inside(join(
    STATE, "interactive/profiles", config.profileId,
  ));
  return {
    root,
    agentDir: inside(join(root, "agent")),
    authFile: inside(join(root, "agent/auth.db")),
  };
}

function inspectAuth(config: ChatConfig): DoctorCheck {
  try {
    const profile = privateProfile(config);
    for (const path of [
      STATE,
      join(STATE, "interactive"),
      join(STATE, "interactive/profiles"),
    ]) {
      if (existsSync(path) && !protectedDirectory(path, false)) {
        return blocked("private-auth", "profile-parent-not-protected", false);
      }
    }
    for (const path of [profile.root, profile.agentDir]) {
      if (existsSync(path) && !protectedDirectory(path, true)) {
        return blocked("private-auth", "profile-directory-not-private", false);
      }
    }

    if (!existsSync(profile.authFile)) {
      return observed(
        "private-auth", false, "app-private-login-not-stored",
        { provider: config.provider, providerVerified: false }, false,
      );
    }

    const stat = lstatSync(profile.authFile);
    if (
      !stat.isFile() ||
      stat.isSymbolicLink() ||
      stat.uid !== process.getuid?.() ||
      stat.nlink !== 1 ||
      (stat.mode & 0o077) !== 0 ||
      stat.size > 128 * 1024 * 1024
    ) {
      return blocked("private-auth", "auth-storage-not-private", false);
    }

    const opened = openReadOnlyProjectDatabase(profile.authFile);
    try {
      // No token/data/identity column is selected. No AuthStorage/refresher exists.
      const row = object(opened.db.query(`
        SELECT
          count(*) AS total,
          coalesce(sum(credential_type = 'oauth'
            AND disabled_cause IS NULL), 0) AS enabledOAuth,
          coalesce(sum(credential_type <> 'oauth'), 0) AS unsupported
        FROM auth_credentials
        WHERE provider = ?
      `).get(config.provider));

      const enabledOAuth = count(row.enabledOAuth);
      const unsupported = count(row.unsupported);
      return {
        ...observed(
          "private-auth",
          enabledOAuth > 0 && unsupported === 0,
          unsupported ? "unsupported-stored-credential-type" :
            enabledOAuth ? "oauth-rows-present-unverified" :
              "no-enabled-oauth-row",
          {
            totalProviderRows: count(row.total),
            enabledOAuthRows: enabledOAuth,
            unsupportedRows: unsupported,
            readMode: opened.readMode,
            expiryChecked: false,
            providerVerified: false,
            operationLockPresent: existsSync(
              inside(join(profile.agentDir, "auth-operation.lock")),
            ),
          },
          false,
        ),
        ...(unsupported ? { status: "blocked" as const } : {}),
      };
    } finally {
      opened.db.close();
    }
  } catch {
    return blocked("private-auth", "private-auth-metadata-unreadable", false);
  }
}

function inspectSSH(config: ChatConfig): DoctorCheck[] {
  if (config.worker.kind !== "ssh-linux") return [];
  const checks: DoctorCheck[] = [];
  const directoryPath = join(STATE, "interactive/ssh");

  try {
    checks.push(observed(
      "ssh-private-directory",
      protectedDirectory(directoryPath, true),
      "operator-owned-private-directory",
    ));
  } catch {
    checks.push(observed(
      "ssh-private-directory", false, "private-ssh-directory-missing",
    ));
  }

  try {
    const path = inside(config.worker.knownHosts);
    const stat = lstatSync(path);
    const safe = stat.isFile() &&
      !stat.isSymbolicLink() &&
      stat.uid === process.getuid?.() &&
      (stat.mode & 0o022) === 0 &&
      stat.size > 0 &&
      stat.size <= 1024 * 1024;
    if (!safe) throw new Error("unsafe-known-host-file");

    const host = config.worker.destination.split("@")[1];
    const lookup = config.worker.port === 22
      ? host : `[${host}]:${config.worker.port}`;
    const result = spawnSync("/usr/bin/ssh-keygen", [
      "-F", lookup, "-f", path,
    ], {
      env: {
        PATH: "/usr/bin:/bin:/usr/sbin:/sbin",
        HOME: join(STATE, "home"),
        LANG: "C",
      },
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 5000,
      maxBuffer: 64 * 1024,
    });

    checks.push(observed(
      "ssh-host-key",
      !result.error && result.status === 0 && result.stdout.length > 0,
      "local-enrollment-lookup-only",
      { liveHostIdentityVerified: false },
    ));
  } catch {
    checks.push(blocked(
      "ssh-host-key", "verified-host-key-file-missing-or-unusable",
    ));
  }
  return checks;
}

function metadataChecks(
  metadata: IntegrationRuntimeMetadata,
  nodeExecuted = false,
): DoctorCheck[] {
  const tls = metadata.lspServers.some(
    server => server.name === "typescript-language-server",
  );
  return [
    observed("worker:node", true, "protected-linux-registration",
      { executable: metadata.node.executable, sha256: metadata.node.sha256 },
      true, nodeExecuted),
    {
      ...observed("worker:tls", tls, "protected-pinned-registration",
        {
          expectedLanguageServer: "6.0.2",
          expectedTypeScript: "6.0.3",
          actualLspOperationExercised: false,
        }, false),
      configured: tls,
      status: tls ? "present" : "not-configured",
    },
    {
      ...observed(
        "worker:mcp",
        metadata.mcpServers.length > 0,
        "protected-command-digests-only",
        {
          serverNames: metadata.mcpServers.map(entry => entry.server.name),
          registeredServers: metadata.mcpServers.length,
        },
        false,
      ),
      configured: metadata.mcpServers.length > 0,
      status: metadata.mcpServers.length ? "present" : "not-configured",
    },
  ];
}

function historicalEvidence(): {
  artifact: string;
  observedAt: string | null;
  recordedPassed: boolean;
  assurance: "historical-scoped-record-not-current-acceptance";
}[] {
  return [
    ".state/harness/verification/interactive-ssh-registered-mcp-smoke.json",
    ".state/harness/verification/interactive-ssh-workspace-browser-smoke.json",
  ].flatMap(artifact => {
    try {
      const value = object(JSON.parse(readProject(artifact)));
      const date = typeof value.observedAt === "string" &&
        value.observedAt.length <= 64 &&
        /^[0-9T:Z.+-]+$/.test(value.observedAt)
        ? value.observedAt : null;
      return [{
        artifact,
        observedAt: date,
        recordedPassed: value.status === "passed",
        assurance: "historical-scoped-record-not-current-acceptance" as const,
      }];
    } catch {
      return [];
    }
  });
}

async function inspectData(
  configPath: string,
  full: boolean,
): Promise<DoctorCheck[]> {
  const checks: DoctorCheck[] = [];
  try {
    // Read only data-related fields. Never resolve model/actor environment refs.
    const raw = object(JSON.parse(readProject(configPath)));
    const h1 = object(raw.hackerone);
    const pin = object(h1.reviewedBundle);
    if (
      typeof pin.manifestPath !== "string" ||
      typeof pin.sha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(pin.sha256)
    ) throw new Error("invalid-reviewed-pin");

    const manifestPath = inside(pin.manifestPath);
    const base = inside("harness/reference-bundles");
    const rel = relative(base, manifestPath);
    if (
      !rel || rel === ".." || rel.startsWith(`..${sep}`) ||
      isAbsolute(rel) || !manifestPath.endsWith("/manifest.json")
    ) throw new Error("invalid-reviewed-manifest-path");

    const text = readProject(manifestPath);
    if (Buffer.byteLength(text) > 16 * 1024 * 1024) {
      throw new Error("manifest-bound");
    }
    if (
      sha256(text) !== pin.sha256 ||
      readProject(`${manifestPath}.sha256`) !== `${pin.sha256}\n`
    ) throw new Error("manifest-pin-mismatch");

    checks.push(observed(
      "data:h1-manifest", true, "configured-manifest-pin-matches",
      { sha256: pin.sha256, completeMembersChecked: false },
    ));

    if (full) {
      const { loadReviewedH1Bundle } =
        await import("./h1-reviewed-bundle");
      const bundle = loadReviewedH1Bundle({
        manifestPath,
        sha256: pin.sha256,
      });

      const facts = bundle.withReadOperation(() => {
        const selection = h1.methodIds ?? [];
        if (
          !Array.isArray(selection) ||
          selection.length > 32 ||
          selection.some(id =>
            typeof id !== "string" ||
            !/^mth_[a-f0-9]{16}$/.test(id) ||
            !bundle.methods.has(id),
          ) ||
          new Set(selection).size !== selection.length
        ) throw new Error("selected-method-set-unavailable");
        return {
          admittedReports: bundle.reportCards.size,
          admittedMethods: bundle.methods.size,
          selectedMethods: selection.length,
          admittedRecords: bundle.records.size,
        };
      });
      checks.push(observed(
        "data:h1-members", true, "full-existing-loader-verification",
        facts, true, true,
      ));
    } else {
      checks.push(observed(
        "data:h1-members", "unknown",
        "not-exercised-use-verify-data",
        { namespaceAndMemberHashesVerified: false }, false,
      ));
    }

    if (typeof raw.knowledgeDb !== "string") {
      throw new Error("knowledge-path-not-configured");
    }
    const databasePath = inside(raw.knowledgeDb);
    const stat = lstatSync(databasePath);
    if (!stat.isFile() || stat.isSymbolicLink()) {
      throw new Error("knowledge-database-not-regular");
    }
    checks.push(observed(
      "data:knowledge-file", true, "configured-project-database-present",
    ));

    if (full) {
      const opened = openReadOnlyProjectDatabase(databasePath);
      try {
        opened.db.exec("BEGIN");
        const quick = object(
          opened.db.query("PRAGMA quick_check").get(),
        );
        if (quick.quick_check !== "ok") {
          throw new Error("knowledge-integrity-failed");
        }
        const violations =
          opened.db.query("PRAGMA foreign_key_check").all().length;
        if (violations !== 0) {
          throw new Error("knowledge-foreign-key-failed");
        }

        const totals: Record<string, Fact> = {
          readMode: opened.readMode,
          foreignKeyViolations: violations,
        };
        for (const table of [
          "catalog_items",
          "raw_documents",
          "knowledge_extractions",
          "omp_skills",
        ] as const) {
          const row = object(opened.db.query(
            `SELECT count(*) AS n FROM ${table}`,
          ).get());
          totals[table] = count(row.n);
        }
        checks.push(observed(
          "data:knowledge-integrity", true,
          "readonly-integrity-and-metadata-counts",
          totals, true, true,
        ));
      } finally {
        opened.db.close();
      }
    } else {
      checks.push(observed(
        "data:knowledge-integrity", "unknown",
        "not-exercised-use-verify-data", {}, false,
      ));
    }
  } catch {
    checks.push(blocked(
      "data:inspection", "configured-data-pin-or-integrity-unavailable",
    ));
  }
  return checks;
}

export function requireWorkbenchRuntime(): void {
  if (inspectWorkbenchRuntime().some(check => !check.ok)) {
    throw new Error(
      "Pinned native workbench dependencies are missing or their maintained patches are not installed; run workbench-doctor",
    );
  }
}

export async function inspectWorkbench(
  input: WorkbenchDoctorOptions = {},
) {
  if (input.controlPath && !input.probeWorker) {
    throw new Error("control-path-requires-explicit-worker-probe");
  }

  const checks: DoctorCheck[] = inspectWorkbenchRuntime().map(check =>
    observed(
      `runtime:${check.name}`,
      check.ok,
      check.code,
      {
        ...(check.version ? { version: check.version } : {}),
        ...(check.patchSha256
          ? { patchSha256: check.patchSha256 } : {}),
        behavioralCoverageProved: false,
      },
    )
  );

  const configPath = input.configPath ??
    `harness/configs/interactive-${process.platform === "linux" ? "linux" : "macos"}.json`;
  let config: ChatConfig | undefined;

  try {
    config = parseChatConfig(
      JSON.parse(readProject(configPath)),
      { createWorkspace: false },
    );
    checks.push(observed(
      "chat-config", true, "explicit-no-target-chat-config",
      { provider: config.provider, profileId: config.profileId },
    ));
    checks.push(observed(
      "workspace",
      existsSync(config.workspace) &&
        lstatSync(config.workspace).isDirectory(),
      "configured-workspace-not-auto-created",
      { path: config.workspace },
    ));
    checks.push(inspectAuth(config));
    checks.push(...inspectSSH(config));
  } catch {
    checks.push(blocked(
      "chat-config", "chat-config-invalid-or-unreadable",
    ));
  }

  let fixtureRequests = 0;
  let probeStatus: "not-run" | "passed" | "failed" | "cancelled" = "not-run";
  let cleanupComplete: boolean | null = null;

  if (config) {
    if (config.worker.kind === "local-linux") {
      if (process.platform !== "linux") {
        checks.push(blocked(
          "worker:backend", "local-linux-required-no-macos-fallback",
        ));
      } else {
        checks.push(observed(
          "worker:bwrap",
          executablePresent("/usr/bin/bwrap"),
          "executable-presence-only",
        ));
        checks.push(observed(
          "worker:chromium",
          executablePresent("/usr/lib/chromium/chromium-headless-shell"),
          "dedicated-engine-presence-only",
        ));
        try {
          const { integrationRuntimeMetadata } =
            await import("./linux-integration-runtime");
          const scope = {
            projectRoot: ROOT,
            workspace: config.workspace,
            guestWorkspace: config.workspace,
          };
          const metadata = parseIntegrationRuntimeMetadata(
            integrationRuntimeMetadata({
              schemaVersion: 1,
              op: "metadata",
              ...scope,
            }),
            scope,
          );
          checks.push(...metadataChecks(metadata));
        } catch {
          checks.push(blocked(
            "worker:registration",
            "private-linux-registration-or-pinned-runtime-unavailable",
          ));
        }
      }
    } else {
      for (const id of ["bwrap", "chromium", "node", "tls", "mcp"]) {
        checks.push(observed(
          `worker:${id}`, "unknown",
          "vm-not-contacted-without-explicit-probe",
          {}, id !== "tls" && id !== "mcp",
        ));
      }
    }

    if (input.probeWorker) {
      const blockers = checks.some(check =>
        check.required &&
        (check.status === "missing" || check.status === "blocked"),
      );
      if (blockers) {
        probeStatus = "failed";
        checks.push(blocked(
          "worker:probe", "local-prerequisites-block-worker-probe",
        ));
      } else {
        const profile = privateProfile(config);
        const { bootstrapProfile } = await import("./chat-entry");
        bootstrapProfile({ agentDir: directory(profile.agentDir) });

        const { probeWorkbenchWorker } =
          await import("./workbench-worker-probe");
        const result = await probeWorkbenchWorker(config, {
          signal: input.signal,
          controlPath: input.controlPath,
        });

        probeStatus = result.status;
        fixtureRequests = result.ownedFixtureHttpRequests;
        cleanupComplete = result.cleanupComplete;

        const replacement = new Set(result.checks.map(check => check.id));
        for (let index = checks.length - 1; index >= 0; index--) {
          if (replacement.has(checks[index].id)) checks.splice(index, 1);
        }
        checks.push(...result.checks);

        if (result.metadata) {
          const metadataIds = new Set([
            "worker:node", "worker:tls", "worker:mcp",
          ]);
          for (let index = checks.length - 1; index >= 0; index--) {
            if (
              metadataIds.has(checks[index].id) &&
              !result.checks.some(check => check.id === checks[index].id)
            ) checks.splice(index, 1);
          }
          const already = new Set(result.checks.map(check => check.id));
          checks.push(...metadataChecks(
            result.metadata, result.nodeExecuted,
          ).filter(check => !already.has(check.id)));
        }
      }
    }
  }

  checks.push(...await inspectData(
    input.dataConfigPath ??
      "harness/configs/stage2-combined-h1-and-licensed-skill-rag.json",
    input.verifyData === true,
  ));

  const failed = checks.some(check =>
    check.required &&
    (check.status === "missing" || check.status === "blocked"),
  );
  const unknown = checks.some(check =>
    check.required && check.status === "unverified",
  );

  return {
    schemaVersion: 1,
    kind: "interactive-workbench-setup-doctor",
    observedAt: new Date().toISOString(),
    status: failed ? "setup-blocked" :
      unknown ? "setup-unverified" : "setup-observed",
    exitCode: failed ? 2 : unknown ? 3 : 0,
    checks,
    workerProbe: {
      requested: input.probeWorker === true,
      status: probeStatus,
      cleanupComplete,
      ownedFixtureHttpRequests: fixtureRequests,
    },
    dataScope: "files-on-the-invoking-machine",
    historicalEvidence: historicalEvidence(),
    providerInferenceExercised: false,
    providerAuthenticationVerified: false,
    modelCalls: 0,
    configuredTargetRequests: 0,
    spendingAccountOpened: false,
    systemGateS: "not-assessed",
    limitations: [
      "Stored OAuth row counts are not expiry, refresh, account-selection or provider-inference proof.",
      "Installed patch postimages are static integrity observations, not feature-parity acceptance.",
      "Default VM presence is unknown; SSH is contacted only with --probe-worker true.",
      "The explicit smoke exercises contained workspace, Chromium and configured MCP startup; it does not execute an LSP semantic operation.",
      "Local data observations do not prove current VM data equality.",
      "Historical scoped artifacts are not current source/configuration acceptance.",
    ],
  };
}

export async function launchWorkbenchDoctor(args: string[]): Promise<void> {
  const opts = options(args, [
    "--config", "--data-config", "--probe-worker",
    "--verify-data", "--control-path",
  ]);
  for (const key of ["--probe-worker", "--verify-data"]) {
    if (opts[key] !== undefined && opts[key] !== "true") {
      throw new Error("explicit-doctor-action-requires-true");
    }
  }

  const controller = new AbortController();
  let interrupted: "SIGINT" | "SIGTERM" | undefined;
  const interrupt = () => {
    interrupted = "SIGINT";
    controller.abort();
  };
  const terminate = () => {
    interrupted = "SIGTERM";
    controller.abort();
  };
  process.once("SIGINT", interrupt);
  process.once("SIGTERM", terminate);

  try {
    const report = await inspectWorkbench({
      configPath: opts["--config"],
      dataConfigPath: opts["--data-config"],
      probeWorker: opts["--probe-worker"] === "true",
      verifyData: opts["--verify-data"] === "true",
      controlPath: opts["--control-path"],
      signal: controller.signal,
    });
    console.log(JSON.stringify(report, null, 2));
    process.exitCode = interrupted === "SIGINT" ? 130 :
      interrupted === "SIGTERM" ? 143 : report.exitCode;
  } finally {
    process.off("SIGINT", interrupt);
    process.off("SIGTERM", terminate);
  }
}
