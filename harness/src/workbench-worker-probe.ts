import { randomUUID } from "node:crypto";
import { dirname } from "node:path";
import type { ChatConfig } from "./chat-config";
import type { DoctorCheck } from "./workbench-doctor";
import type { IntegrationRuntimeMetadata } from "./integration-runtime";
import { parseIntegrationRuntimeMetadata } from "./integration-runtime";
import { ROOT } from "./paths";
import { RemoteWorkspaceConnection } from "./remote-workspace";
import { createWorkspaceTools } from "./workspace-tools";
import { createBrowserSession } from "./browser-session";
import { createContainedMCP } from "./mcp-integration";

function quote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function pass(
  id: string,
  code: string,
  facts: DoctorCheck["facts"] = {},
): DoctorCheck {
  return {
    id, required: true, configured: true, present: true,
    exercised: true, status: "present", code, facts,
  };
}

export async function probeWorkbenchWorker(
  config: ChatConfig,
  options: { signal?: AbortSignal; controlPath?: string },
): Promise<{
  status: "passed" | "failed" | "cancelled";
  checks: DoctorCheck[];
  metadata?: IntegrationRuntimeMetadata;
  nodeExecuted: boolean;
  cleanupComplete: boolean;
  ownedFixtureHttpRequests: number;
}> {
  const deadline = AbortSignal.timeout(90_000);
  const signal = options.signal
    ? AbortSignal.any([options.signal, deadline])
    : deadline;
  const checks: DoctorCheck[] = [];
  const resources: { close(): Promise<void> }[] = [];
  let remote: RemoteWorkspaceConnection | undefined;
  let server: ReturnType<typeof Bun.serve> | undefined;
  let metadata: IntegrationRuntimeMetadata | undefined;
  let active = "worker:connection";
  let failed = false;
  let nodeExecuted = false;
  let cleanupComplete = true;
  let ownedFixtureHttpRequests = 0;

  try {
    signal.throwIfAborted();
    if (config.worker.kind === "ssh-linux") {
      remote = new RemoteWorkspaceConnection(config.worker, {
        existingControlPath: options.controlPath,
      });
      metadata = await remote.integrationMetadata(
        config.workspace, signal,
      );
    } else {
      if (options.controlPath || process.platform !== "linux") {
        throw new Error("invalid-local-worker-probe");
      }
      const { integrationRuntimeMetadata } =
        await import("./linux-integration-runtime");
      const scope = {
        projectRoot: ROOT,
        workspace: config.workspace,
        guestWorkspace: config.workspace,
      };
      metadata = parseIntegrationRuntimeMetadata(
        integrationRuntimeMetadata({
          schemaVersion: 1,
          op: "metadata",
          ...scope,
        }),
        scope,
      );
    }

    active = "worker:bwrap";
    const workspace = await createWorkspaceTools({
      workspace: config.workspace,
      workspaceAccess: "read-only",
      spawnWorker: remote?.spawnWorkspace,
      signal,
      lifetimeMs: 60_000,
      startupTimeoutMs: 20_000,
      requestTimeoutMs: 20_000,
      maxOutputBytes: 1024 * 1024,
    });
    resources.push(workspace);

    const token = randomUUID();
    const deniedFile = `.harness-doctor-${randomUUID()}.txt`;
    const registration =
      `${metadata.projectRoot}/.state/harness/integrations/linux.json`;
    const command = [
      "set -eu",
      `test "$(pwd)" = ${quote(config.workspace)}`,
      "tmp=$(mktemp /tmp/harness-doctor.XXXXXX)",
      `trap 'rm -f -- "$tmp"' EXIT`,
      `printf %s ${quote(token)} > "$tmp"`,
      `test "$(cat -- "$tmp")" = ${quote(token)}`,
      `test ! -r ${quote(registration)}`,
      `if printf x > ${quote(deniedFile)}; then`,
      `  rm -f -- ${quote(deniedFile)}`,
      "  exit 41",
      "fi",
      `test ! -e ${quote(deniedFile)}`,
      "printf 'contained-doctor-ok\\n'",
    ].join("\n");

    const execution = await workspace.executeBash(command, {
      signal,
      timeoutMs: 10_000,
    });
    if (
      execution.exitCode !== 0 ||
      execution.cancelled ||
      execution.timedOut ||
      !execution.output.includes("contained-doctor-ok")
    ) {
      throw new Error("contained-workspace-control-failed");
    }
    checks.push(pass(
      "worker:bwrap",
      "actual-contained-process-and-filesystem-controls",
      {
        privateTempWriteRead: true,
        protectedRegistrationUnreadable: true,
        workspaceWriteDenied: true,
        writableWorkspaceOperationProved: false,
      },
    ));

    active = "worker:chromium";
    const nonce = randomUUID();
    const receiptIds = new Set<string>();
    server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(request) {
        const path = new URL(request.url).pathname;
        if (path === "/favicon.ico") {
          return new Response(null, { status: 204 });
        }
        if (path !== "/owned-doctor") {
          return new Response("not found", { status: 404 });
        }
        return new Response(
          `<title>owned harness doctor</title><script>window.__harnessDoctor=${JSON.stringify(nonce)}</script>`,
          { headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "no-store",
          } },
        );
      },
    });
    const origin = `http://127.0.0.1:${server.port}`;

    const browser = await createBrowserSession({
      workspace: config.workspace,
      spawnWorker: remote?.spawnBrowser,
      signal,
      lifetimeMs: 60_000,
      startupTimeoutMs: 20_000,
      requestTimeoutMs: 10_000,
      operationTimeoutMs: 15_000,
      maxRequests: 8,
      maxRequestBytes: 4096,
      maxResponseBytes: 64 * 1024,
      maxDomChars: 16 * 1024,
      maxEvaluationChars: 4096,
      request: async (request, requestSignal) => {
        const receiptId = `owned-doctor-${randomUUID()}`;
        const url = new URL(request.url);
        if (
          url.origin !== origin ||
          !["/owned-doctor", "/favicon.ico"].includes(url.pathname) ||
          !["GET", "HEAD"].includes(request.method)
        ) {
          return {
            kind: "blocked",
            reason: "Outside the exact owned doctor fixture",
            receiptId,
          };
        }

        const response = await fetch(request.url, {
          method: request.method,
          headers: request.headers,
          redirect: "manual",
          signal: requestSignal,
        });
        ownedFixtureHttpRequests++;
        receiptIds.add(receiptId);
        return {
          kind: "response",
          status: response.status,
          headers: [...response.headers.entries()]
            .map(([name, value]) => ({ name, value })),
          body: new Uint8Array(await response.arrayBuffer()),
          receiptId,
        };
      },
    });
    resources.push(browser);

    const navigation = await browser.navigate(
      `${origin}/owned-doctor`, { signal },
    );
    const evaluated = await browser.evaluate(
      "window.__harnessDoctor", { signal },
    );
    if (
      !navigation.evidenceEligible ||
      !evaluated.evidenceEligible ||
      evaluated.value !== nonce ||
      evaluated.traffic.length === 0 ||
      !evaluated.traffic.every(entry =>
        entry.delivered &&
        !!entry.receiptId &&
        receiptIds.has(entry.receiptId),
      )
    ) {
      throw new Error("real-browser-execution-not-proved");
    }
    if (browser.browserVersion !== "HeadlessChrome/154.0.8037.92") {
      throw new Error("browser-version-pin-mismatch");
    }
    checks.push(pass(
      "worker:chromium",
      "actual-owned-page-execution-through-host-authority",
      {
        browserVersion: browser.browserVersion,
        deliveredReceipts: evaluated.traffic.length,
        independentFindingVerdict: false,
      },
    ));

    if (metadata.mcpServers.length) {
      active = "worker:mcp";
      const servers = metadata.mcpServers.map(entry => entry.server);
      const mcp = await createContainedMCP({
        workspace: config.workspace,
        workspaceAccess: "read-only",
        servers,
        approvedExecutableRoots: remote
          ? [] : [...new Set(servers.map(server => dirname(server.command)))],
        approvedRuntimePaths: remote
          ? [] : [...new Set(servers.flatMap(
              server => [...(server.runtimePaths ?? [])],
            ))],
        remoteAuthority: remote?.remoteAuthority,
        signal,
        lifetimeMs: 60_000,
        maxOutputBytes: 8 * 1024 * 1024,
        // No approveCall: every actual tool call remains denied.
      });
      resources.push(mcp);
      const startup = await mcp.manager.waitForStartup(20_000);
      if (startup.failed.length || startup.pending.length) {
        throw new Error("registered-mcp-startup-incomplete");
      }
      if (
        mcp.tools.length !== 0 ||
        mcp.manager.getTools().length !== 0 ||
        mcp.catalog().some(entry => entry.admitted)
      ) {
        throw new Error("mcp-quarantine-was-not-preserved");
      }

      nodeExecuted = servers.some(
        server => server.command === metadata!.node.executable,
      );
      checks.push(pass(
        "worker:mcp",
        "actual-registered-handshake-with-no-tool-admission",
        {
          connectedServers: startup.connected.length,
          discoveredDescriptors: mcp.catalog().length,
          admittedTools: 0,
          toolCalls: 0,
        },
      ));
    }
  } catch {
    failed = true;
    checks.push({
      id: active,
      required: true,
      configured: true,
      present: "unknown",
      exercised: false,
      status: "blocked",
      code: options.signal?.aborted
        ? "operator-cancelled"
        : signal.aborted
          ? "probe-deadline-reached"
          : "explicit-worker-probe-failed",
    });
  } finally {
    // Independently attempt every teardown; a failure cannot skip SSH cleanup.
    for (const resource of resources.reverse()) {
      try {
        await resource.close();
      } catch {
        cleanupComplete = false;
      }
    }
    if (server) {
      try {
        await server.stop(true);
      } catch {
        cleanupComplete = false;
      }
    }
    if (remote) {
      try {
        await remote.close();
      } catch {
        cleanupComplete = false;
      }
    }
    if (!cleanupComplete) {
      failed = true;
      checks.push({
        id: "worker:cleanup",
        required: true,
        configured: true,
        present: "unknown",
        exercised: true,
        status: "blocked",
        code: "worker-cleanup-not-confirmed",
      });
    }
  }

  return {
    status: options.signal?.aborted ? "cancelled" :
      failed ? "failed" : "passed",
    checks,
    metadata,
    nodeExecuted,
    cleanupComplete,
    ownedFixtureHttpRequests,
  };
}
