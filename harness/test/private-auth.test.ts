import { expect, test } from "bun:test";
import { join } from "node:path";
import { existsSync, rmSync } from "node:fs";
import { initialChatConfig } from "../src/chat-config";
import { privateChatProfile } from "../src/chat-store";
import { newId, ROOT, writeJson } from "../src/paths";

async function engineering(scenario: string): Promise<Record<string, unknown>> {
  const workspaceId = newId("authfixture");
  const config = initialChatConfig(join(ROOT, "harness/workspaces", workspaceId));
  config.profileId = `auth-${newId("fixture").slice(8)}`;
  const profile = privateChatProfile(config);
  const child = Bun.spawn([
    process.execPath, "--no-env-file", "--no-install", "--config=/dev/null",
    join(ROOT, "harness/test/helpers/private-auth-engineering.ts"),
    scenario, config.profileId, workspaceId,
  ], {
    cwd: ROOT, stdin: "ignore", stdout: "pipe", stderr: "pipe", timeout: 15_000,
    env: { PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", HOME: join(ROOT, ".state/harness/home"), LANG: "C" },
  });
  try {
    const [stdout, stderr, exit] = await Promise.all([
      new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited,
    ]);
    if (exit !== 0) throw new Error(`Private-auth engineering scenario failed: ${scenario}: ${stderr.slice(-4000)}`);
    const prefix = "PRIVATE_AUTH_ENGINEERING_RESULT ";
    const line = stdout.split("\n").find(value => value.startsWith(prefix));
    if (!line) throw new Error("Missing private-auth engineering result");
    const value: unknown = JSON.parse(line.slice(prefix.length));
    if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid native auth result");
    const result: Record<string, unknown> = value;
    expect(result.provenance).toBe("engineering-owned-provider-fixture");
    expect(result.providerInferenceExecuted).toBe(false);
    expect(result.rejectedEgress).toBe(0);
    return result;
  } finally {
    try {
      if (child.exitCode === null) child.kill("SIGKILL");
      await child.exited;
    } finally {
      rmSync(config.workspace, { recursive: true, force: true });
      rmSync(profile.dir, { recursive: true, force: true });
    }
  }
}

test("private empty setup is offline, target-free and does not open a spending account", async () => {
  const result = await engineering("empty");
  expect(result.status).toMatchObject({
    state: "signed-out",
    oauthCredentials: 0,
    catalogEligibleModels: 0,
    providerInferenceVerified: false,
    verification: "local-storage-only",
  });
  expect(result.tokenRequests).toBe(0);
  expect(result.spendingAccountCreated).toBe(false);
});

test("native PKCE login unlocks native models and persists the private native OAuth row", async () => {
  const result = await engineering("login");
  expect(result.before).toBe(0);
  expect(result.selectedModelAvailable).toBe(true);
  expect(result.state).toBe("stored");
  expect(result.durableCredential).toBe(true);
  expect(result.nativeKeyResolved).toBe(true);
  expect(result.tokenRequests).toBe(1);
  expect(result.spendingAccountCreated).toBe(false);
});

test("cancellation rejects late exchange results and permits a fresh native login", async () => {
  const result = await engineering("cancel");
  expect(result.firstCancelled).toBe(true);
  expect(result.cancelledExchangeCommitted).toBe(false);
  expect(result.nextLoginSucceeded).toBe(true);
});

test("native expiry refresh preserves transient grants, rotates recovered grants and disables invalid grants", async () => {
  const result = await engineering("refresh");
  expect(result.expiredState).toBe("expired");
  expect(result.transientPreserved).toBe(true);
  expect(result.recoveredState).toBe("stored");
  expect(result.rejectedState).toBe("signed-out");
  expect(result.rejectedEligibleModels).toBe(0);
  expect(result.statusesRedacted).toBe(true);
});

test("cancelled native resolution retains its rotated grant across close", async () => {
  const result = await engineering("drain");
  expect(result.waitedForPersistence).toBe(true);
  expect(result.nextNativeRefreshSucceeded).toBe(true);
});

test("logout removes durable private availability without API-key substitution or budget reset", async () => {
  const result = await engineering("logout");
  expect(result).toMatchObject({
    state: "signed-out",
    catalogEligibleModels: 0,
    activeRows: 0,
    apiKeySubstitutionDenied: true,
    spendingAccountCreated: false,
  });
});

test("concurrent auth mutations fail closed and cancellation releases the operation lock", async () => {
  const result = await engineering("lock");
  expect(result.concurrentMutationDenied).toBe(true);
  expect(result.state).toBe("signed-out");
  expect(result.lockReleased).toBe(true);
});

test("actual CLI auth status is non-TTY/offline while auth mutations reject a pipe", async () => {
  const config = initialChatConfig(join(ROOT, "harness/workspaces", newId("authcli")));
  config.profileId = `auth-${newId("cli").slice(4)}`;
  const profile = privateChatProfile(config);
  const configPath = join(profile.dir, "engineering-config.json");
  writeJson(configPath, config);
  try {
    for (const command of ["chat-auth-status", "chat-login", "chat-auth-refresh", "chat-logout"]) {
      const child = Bun.spawn([
        process.execPath, "--no-env-file", "--no-install", "--config=/dev/null",
        join(ROOT, "harness/src/cli.ts"),
        command,
        "--config",
        configPath,
      ], {
        cwd: ROOT,
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
        env: {
          ...process.env,
          OMP_PROFILE: "engineering-ambient-profile-must-not-be-used",
          OMP_AUTH_BROKER_URL: "http://127.0.0.1:9",
          OPENAI_API_KEY: "engineering-ambient-api-key-must-not-be-used",
        },
      });
      const [stdout, stderr, exit] = await Promise.all([
        new Response(child.stdout).text(),
        new Response(child.stderr).text(),
        child.exited,
      ]);
      if (command === "chat-auth-status") {
        expect(exit).toBe(0);
        expect(JSON.parse(stdout.trim())).toMatchObject({
          provider: "openai-codex",
          state: "signed-out",
          providerInferenceVerified: false,
          provenance: "native-sdk",
        });
      } else {
        expect(exit).toBe(1);
        expect(stderr).toContain("real operator terminal");
      }
      expect(stdout + stderr).not.toContain("engineering-ambient-api-key-must-not-be-used");
      expect(existsSync(join(profile.dir, "account.sqlite"))).toBe(false);
    }
  } finally {
    rmSync(config.workspace, { recursive: true, force: true });
    rmSync(profile.dir, { recursive: true, force: true });
  }
});


test("near-expiry credentials are refresh-due rather than falsely expired", async () => {
  const result = await engineering("refresh-due");
  expect(result.status).toMatchObject({ state: "stored", refreshDueCredentials: 1 });
});
