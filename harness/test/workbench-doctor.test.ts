import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  initialChatConfig,
  type ChatConfig,
} from "../src/chat-config";
import { ChatAccount } from "../src/chat-store";
import {
  directory, newId, ROOT, STATE, writeJson,
} from "../src/paths";

const cleanup: string[] = [];

afterEach(() => {
  for (const path of cleanup.splice(0)) {
    rmSync(path, { recursive: true, force: true });
  }
});

function fixture() {
  const id = newId("doctor").toLowerCase();
  const root = directory(`.state/harness/tests/${id}`);
  const workspace = join(ROOT, "harness/workspaces", id);
  const config = initialChatConfig(workspace);
  config.profileId = id.replaceAll("_", "-");
  const configPath = join(root, "config with spaces.json");
  writeJson(configPath, config);
  cleanup.push(
    root,
    workspace,
    join(STATE, "interactive/profiles", config.profileId),
  );
  return { root, config, configPath };
}

async function invoke(
  args: string[],
  env: Record<string, string | undefined> = {},
  cwd = ROOT,
) {
  const child = Bun.spawn([
    join(ROOT, "harness/devox"),
    "--bun", process.execPath,
    ...args,
  ], {
    cwd,
    env: { ...process.env, ...env },
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  const timer = setTimeout(() => child.kill("SIGKILL"), 30_000);
  try {
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
      child.exited,
    ]);
    return { stdout, stderr, exitCode };
  } finally {
    clearTimeout(timer);
  }
}

function report(text: string): {
  modelCalls: number;
  spendingAccountOpened: boolean;
  workerProbe: { requested: boolean; status: string };
  checks: { id: string; present: boolean | string; status: string }[];
} {
  return JSON.parse(text);
}

test("launcher rejects inherited preload, HOME, PATH and working-directory configuration authority", async () => {
  const f = fixture();
  const marker = join(f.root, "preload-executed");
  const preload = join(f.root, "poison.cjs");
  writeFileSync(
    preload,
    `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "unsafe");`,
  );

  const hostileHome = join(f.root, "hostile-home");
  const hostileBin = join(f.root, "hostile-bin");
  mkdirSync(hostileHome, { recursive: true });
  mkdirSync(hostileBin, { recursive: true });
  const fakeBun = join(hostileBin, "bun");
  writeFileSync(fakeBun, `#!/bin/sh\nprintf unsafe > ${JSON.stringify(marker)}\n`);
  chmodSync(fakeBun, 0o755);
  writeFileSync(
    join(f.root, "bunfig.toml"),
    `preload = [${JSON.stringify(preload)}]\n`,
  );
  writeFileSync(
    join(f.root, ".env"),
    `BUN_OPTIONS=--preload=${preload}\n`,
  );

  const result = await invoke([
    "workbench-doctor", "--config", f.configPath,
  ], {
    HOME: hostileHome,
    PATH: hostileBin,
    BUN_OPTIONS: `--preload=${preload}`,
    NODE_OPTIONS: `--require=${preload}`,
    OMP_AUTH_BROKER_URL: "http://127.0.0.1:9/unapproved",
    OMP_AUTH_BROKER_TOKEN: "DOCTOR_SECRET_CANARY",
    PI_CODING_AGENT_DIR: hostileHome,
  }, f.root);

  expect(existsSync(marker)).toBe(false);
  const value = report(result.stdout);
  expect(value.modelCalls).toBe(0);
  expect(value.spendingAccountOpened).toBe(false);
  expect(value.workerProbe.requested).toBe(false);
  expect(value.workerProbe.status).toBe("not-run");
  expect(result.stdout + result.stderr).not.toContain("DOCTOR_SECRET_CANARY");
});

test("a missing workspace is diagnosed rather than created", async () => {
  const f = fixture();
  rmSync(f.config.workspace, { recursive: true });
  const result = await invoke([
    "workbench-doctor", "--config", f.configPath,
  ]);
  const value = report(result.stdout);
  expect(value.checks.find(check => check.id === "workspace")?.present)
    .toBe(false);
  expect(existsSync(f.config.workspace)).toBe(false);
  expect(existsSync(
    join(STATE, "interactive/profiles", f.config.profileId, "account.sqlite"),
  )).toBe(false);
});

test("doctor does not reopen, advance or reset an existing spending account", async () => {
  const f = fixture();
  const config: ChatConfig = {
    ...f.config,
    budget: {
      maxRequests: 2,
      maxOutputTokens: 20,
      maxTotalTokens: 100,
    },
  };
  writeJson(f.configPath, config);
  const account = new ChatAccount(config);
  account.ledger.reserve({
    inputTokens: 50,
    outputTokens: 20,
    model: "owned-doctor-budget-fixture",
    purpose: "main",
    attribution: { chatId: "owned-doctor-fixture" },
  });
  const before = account.usage();
  const generation = account.generation;
  const databasePath = join(account.dir, "account.sqlite");
  account.close();

  await invoke(["workbench-doctor", "--config", f.configPath]);

  const db = new Database(databasePath, { readonly: true });
  try {
    const stored = db.query(
      "SELECT value FROM meta WHERE key='generation'",
    ).get() as { value: string };
    const attempts = db.query(
      "SELECT count(*) AS n FROM model_attempts",
    ).get() as { n: number };
    expect(Number(stored.value)).toBe(generation);
    expect(attempts.n).toBe(before.admittedAttempts);
  } finally {
    db.close();
  }
});

test("symlinked app-private auth storage is rejected without exporting its contents", async () => {
  const f = fixture();
  const agent = directory(join(
    STATE, "interactive/profiles", f.config.profileId, "agent",
  ));
  const target = join(f.root, "not-auth-storage");
  writeFileSync(target, "PRIVATE_DOCTOR_TARGET_CANARY");
  symlinkSync(target, join(agent, "auth.db"));

  const result = await invoke([
    "workbench-doctor", "--config", f.configPath,
  ]);
  const value = report(result.stdout);
  expect(value.checks.find(check => check.id === "private-auth")?.status)
    .toBe("blocked");
  expect(result.stdout + result.stderr)
    .not.toContain("PRIVATE_DOCTOR_TARGET_CANARY");
  expect(readFileSync(target, "utf8")).toBe("PRIVATE_DOCTOR_TARGET_CANARY");
});

test("missing explicitly selected Bun never falls back to PATH or installs anything", async () => {
  const f = fixture();
  const marker = join(f.root, "fallback-executed");
  const bin = join(f.root, "bin");
  mkdirSync(bin);
  const fake = join(bin, "bun");
  writeFileSync(fake, `#!/bin/sh\nprintf unsafe > ${JSON.stringify(marker)}\n`);
  chmodSync(fake, 0o755);

  const child = Bun.spawn([
    join(ROOT, "harness/devox"),
    "--bun", join(f.root, "missing-bun"),
    "workbench-doctor",
  ], {
    env: { PATH: bin },
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  expect(exitCode).toBe(127);
  expect(existsSync(marker)).toBe(false);
  expect(stdout).toBe("");
  expect(stderr).toContain("Bun is missing");
});

