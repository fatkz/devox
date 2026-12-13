import { afterEach, expect, test } from "bun:test";
import { dirname, join } from "node:path";
import { existsSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { initialChatConfig, parseChatConfig, workspacePath, type ChatConfig } from "../src/chat-config";
import { approveChatGrantExtension, ChatAccount, readChatGrantStatus } from "../src/chat-store";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { newId, ROOT, sha256, STATE, writeJson } from "../src/paths";

const cleanup: string[] = [];
const accounts: ChatAccount[] = [];
const historyEpoch = "8bdd214e-4b71-4e09-bd6a-b99d383ed1af";
function historyDirectory(account: ChatAccount): string {
  return join(account.agentDir, "workbench", sha256(account.config.workspace), "epochs", historyEpoch, "sessions");
}
afterEach(() => {
  for (const account of accounts.splice(0)) { try { account.close(); } catch {} }
  for (const path of cleanup.splice(0)) rmSync(path, { recursive: true, force: true });
});
function config() {
  const workspace = join(ROOT, "harness/workspaces", newId("chat")); cleanup.push(workspace);
  const value = initialChatConfig(workspace); value.profileId = `test-${newId("profile").slice(8)}`;
  cleanup.push(join(STATE, "interactive/profiles", value.profileId));
  return value;
}
function open(value: ChatConfig) {
  const account = new ChatAccount(value); accounts.push(account);
  account.admitHistoryScope(historyDirectory(account), () => {
    if (account.get("generation") !== String(account.generation)) throw new Error("Fixture native generation retired");
  });
  return account;
}

test("ordinary chat needs no target and rejects research or credential authority in its config", () => {
  const value = config();
  expect(parseChatConfig(value).workspace).toBe(value.workspace);
  for (const extra of [{ targets: [] }, { apiKey: "not-a-real-secret" }, { cases: [] }, { actors: [] }]) {
    expect(() => parseChatConfig({ ...value, ...extra })).toThrow("Unknown chat config field");
  }
  for (const path of [ROOT, STATE, join(ROOT, "harness/src"), join(ROOT, "research"), join(ROOT, "deliverables")]) {
    expect(() => workspacePath(path)).toThrow("separate");
  }
  const alias = join(ROOT, "harness/workspaces", newId("alias")); cleanup.push(alias);
  symlinkSync(value.workspace, alias);
  expect(() => workspacePath(join(alias, "nested"))).toThrow("Symlinked");
});

test("new chat sessions, branches and process restarts share rather than reset the usage grant", () => {
  const value = config(); value.budget = { maxRequests: 2, maxOutputTokens: 20, maxTotalTokens: 100 };
  const first = open(value);
  const sessionFile = join(historyDirectory(first), "first.jsonl");
  first.recordSession("first", sessionFile, value.workspace);
  first.ledger.reserve({ inputTokens: 50, outputTokens: 20, model: "codex-model", purpose: "main", attribution: { chatId: "first" } });
  const second = open(value);
  second.recordSession("branch", join(historyDirectory(second), "branch.jsonl"), value.workspace);
  expect(() => second.ledger.reserve({ inputTokens: 20, outputTokens: 20, model: "codex-model", purpose: "child", attribution: { chatId: "branch", parentAgentId: "first" } })).toThrow("token budget exhausted");
  expect(second.usage()).toMatchObject({ admittedAttempts: 1, heldReservationTokens: 70, totalCostUsd: null });
  expect(second.sessions().map(session => session.id).sort()).toEqual(["branch", "first"]);
  expect(() => new ChatAccount({ ...value, budget: { ...value.budget, maxRequests: 200 } })).toThrow("authorization changed");
  expect(() => second.recordSession("first", join(historyDirectory(second), "different.jsonl"), value.workspace)).toThrow("identity");
});

test("operator research approval is source-bound and one-use before any target action", () => {
  const account = open(config());
  account.recordSession("operator", join(historyDirectory(account), "operator.jsonl"), account.config.workspace);
  const research = createOfflineSystemFixture("fixed").config;
  const approval = account.approveResearch("operator", research);
  expect(account.claimResearch(approval.id).targets).toEqual(research.targets);
  expect(() => account.claimResearch(approval.id)).toThrow("already consumed");
  const runId = newId("run"); account.linkRun(approval.id, runId);
  expect(() => account.linkRun(approval.id, newId("run"))).toThrow("already consumed");
  const tampered = account.approveResearch("operator", research);
  writeJson(tampered.path, { ...research, maxRequests: research.maxRequests + 1 });
  expect(() => account.claimResearch(tampered.id)).toThrow("snapshot changed");
});

function grantState(account: ChatAccount) {
  return {
    meta: account.db.query("SELECT key,value FROM meta WHERE key<>'grant' ORDER BY key").all(),
    attempts: account.db.query("SELECT * FROM model_attempts ORDER BY rowid").all(),
    chats: account.db.query("SELECT * FROM chats ORDER BY id").all(),
    approvals: account.db.query("SELECT * FROM research_approvals ORDER BY id").all(),
    events: account.db.query("SELECT * FROM events ORDER BY seq").all(),
  };
}
function nextGrant(value: ChatConfig): ChatConfig {
  return { ...value, budget: { ...value.budget, maxRequests: 150, maxOutputTokens: 4096, maxTotalTokens: 5_000_000 } };
}
function approve(value: ChatConfig) {
  const review = readChatGrantStatus(value);
  if (!review.current) throw new Error("Existing spending account is missing");
  return approveChatGrantExtension(value, review.current.digest, review.proposed.digest);
}

test("grant inspection does not create an account or advance spending generation", () => {
  const value = config();
  const profileDir = join(STATE, "interactive/profiles", value.profileId);
  expect(existsSync(profileDir)).toBe(false);
  expect(readChatGrantStatus(value)).toMatchObject({ current: null, generation: null, usage: null, configuredStoreRole: "execution-authority" });
  expect(() => approve(value)).toThrow("missing");
  expect(existsSync(profileDir)).toBe(false);
  const account = open(value), before = grantState(account);
  expect(readChatGrantStatus(value).generation).toBe(account.generation);
  expect(grantState(account)).toEqual(before);
});

test("approved cumulative grant retains unknown reservation, research authority, auth bytes and event chain", () => {
  const value = config(), account = open(value);
  account.recordSession("operator", join(historyDirectory(account), "operator.jsonl"), value.workspace);
  const approval = account.approveResearch("operator", createOfflineSystemFixture("fixed").config);
  const nativeGrant = { schemaVersion: 1 as const, runId: newId("run"), chatId: "operator", approvalId: approval.id,
    authProfileId: value.profileId, authAccountTag: sha256("owned-fixture-account"), configDigest: approval.configDigest, approvedConfigDigest: approval.configDigest,
    provider: "openai-codex" as const, model: "codex-model", timeoutMs: 1000,
    budget: { maxRequests: 2, maxOutputTokens: 4096, maxTotalTokens: 100000 } };
  account.ledger.openRun(nativeGrant, 1);
  const unknown = account.ledger.reserve({ inputTokens: 59630, outputTokens: 4096, purpose: "main", model: "codex-model", transport: "native-node-http",
    attribution: { chatId: "operator", runId: nativeGrant.runId, runGeneration: 1, provider: "openai-codex", agentId: "root", modelGrantRevision: 1,
      nativeInvocationId: "00000000-0000-4000-8000-000000000001", purposeSource: "native-callsite" } });
  account.ledger.unreconciled(unknown.id, "owned-late-usage");
  const authFile = join(account.agentDir, "auth.db"); writeFileSync(authFile, "owned-auth-store-bytes");
  const before = grantState(account), generation = account.generation;
  const originalRun = account.ledger.readRun(nativeGrant.runId, 1);
  const proposed = nextGrant(value), result = approve(proposed);
  expect(result.generation).toBe(generation);
  const after = grantState(account);
  expect(after.meta).toEqual(before.meta);
  expect(after.attempts).toEqual(before.attempts);
  expect(after.chats).toEqual(before.chats);
  expect(after.approvals).toEqual(before.approvals);
  expect(after.events.slice(0, -1)).toEqual(before.events);
  expect(readFileSync(authFile, "utf8")).toBe("owned-auth-store-bytes");
  expect(account.usage()).toMatchObject({ admittedAttempts: 1, heldReservationTokens: 63726, usageCertainty: "partial-or-unknown", totalCostUsd: null });
  expect(() => account.ledger.reserve({ inputTokens: 35000, outputTokens: 4096, model: "codex-model", purpose: "main" })).toThrow("token budget exhausted");
  const reopened = open(proposed);
  expect(reopened.ledger.readRun(nativeGrant.runId, 1)).toEqual(originalRun);
  const admitted = reopened.ledger.reserve({ inputTokens: 35000, outputTokens: 4096, model: "codex-model", purpose: "main" });
  expect(reopened.ledger.stateOf(admitted.id)).toBe("reserved");
  expect(reopened.usage()).toMatchObject({ admittedAttempts: 2, heldReservationTokens: 102822, totalCostUsd: null });
  expect(() => reopened.ledger.reserve({ inputTokens: 4_900_000, outputTokens: 4096, model: "codex-model", purpose: "main" })).toThrow("token budget exhausted");
  let previousHash = "";
  const events = account.db.query("SELECT at,kind,data,previous_hash,hash FROM events ORDER BY seq").all() as { at: string; kind: string; data: string; previous_hash: string; hash: string }[];
  for (const row of events) {
    expect(row.previous_hash).toBe(previousHash);
    expect(row.hash).toBe(sha256(JSON.stringify({ at: row.at, kind: row.kind, payload: row.data, previousHash })));
    previousHash = row.hash;
  }
  const event = events.find(row => row.kind === "interactive_grant_extended");
  expect(event?.hash).toBe(result.approvalEventHash);
  expect(JSON.parse(event!.data)).toMatchObject({ profileId: value.profileId, generation, grant: { provider: "openai-codex", budget: proposed.budget } });
});

test("output-only boundary review keeps unknown reservations and original overrun evidence before allowing new calls", () => {
  const value = config(), account = open(value);
  const pending = account.ledger.reserve({ inputTokens: 100, outputTokens: 20, model: "codex-model", purpose: "turn", transport: "native-node-http", attribution: { provider: "openai-codex" } });
  const overrun = account.ledger.reserve({ inputTokens: 100, outputTokens: 20, model: "codex-model", purpose: "turn", transport: "native-node-http", attribution: { provider: "openai-codex" } });
  expect(() => account.ledger.settle(overrun.id, { inputTokens: 30, outputTokens: 40 })).toThrow("exceeded");
  const proposed = { ...nextGrant(value), budget: { ...nextGrant(value).budget, maxOutputTokens: 32768 } };
  const pendingReview = readChatGrantStatus(proposed);
  expect(pendingReview.outputReview?.error).toContain("in-flight");
  account.ledger.unreconciled(pending.id, "owned-late-provider-usage");
  const review = readChatGrantStatus(proposed);
  if (!review.current || !review.outputReview) throw new Error("Missing owned output review");
  expect(review.outputReview.error).toBeNull();
  const before = grantState(account), generation = account.generation;
  expect(() => approve(proposed)).toThrow("review digest");
  expect(() => approveChatGrantExtension(proposed, review.current!.digest, review.proposed.digest, pendingReview.outputReview!.digest)).toThrow("review digest");
  expect(grantState(account)).toEqual(before);
  const result = approveChatGrantExtension(proposed, review.current.digest, review.proposed.digest, review.outputReview.digest);
  const after = grantState(account);
  expect(after.attempts).toEqual(before.attempts);
  expect(account.get("generation")).toBe(String(generation));
  expect(account.get("model_budget_breached")).toBe("0");
  expect(account.usage()).toMatchObject({ admittedAttempts: 2, heldReservationTokens: 240, usageCertainty: "partial-or-unknown", totalCostUsd: null });
  const event = account.db.query("SELECT data,hash FROM events WHERE kind='interactive_grant_extended'").get() as { data: string; hash: string };
  expect(event.hash).toBe(result.approvalEventHash);
  expect(JSON.parse(event.data).outputReview).toEqual(review.outputReview);
  const reopened = open(proposed);
  const next = reopened.ledger.reserve({ inputTokens: 100, outputTokens: 30000, model: "codex-model", purpose: "turn" });
  expect(reopened.ledger.stateOf(next.id)).toBe("reserved");
  expect(reopened.usage()).toMatchObject({ admittedAttempts: 3, heldReservationTokens: 30340, totalCostUsd: null });
});

test.each(["input-and-output", "insufficient-output", "unknown-terminal"] as const)("output review cannot bypass another boundary or missing usage (%s)", kind => {
  const value = config(), account = open(value);
  const attempt = account.ledger.reserve({ inputTokens: 100, outputTokens: 20, model: "codex-model", purpose: "turn", transport: "native-node-http", attribution: { provider: "openai-codex" } });
  if (kind === "unknown-terminal") { account.ledger.unreconciled(attempt.id, "owned-missing-terminal"); account.set("model_budget_breached", "1"); }
  else expect(() => account.ledger.settle(attempt.id, { inputTokens: kind === "input-and-output" ? 101 : 30, outputTokens: 5000 })).toThrow("exceeded");
  const proposed = { ...nextGrant(value), budget: { ...nextGrant(value).budget, maxOutputTokens: kind === "insufficient-output" ? 4096 : 32768 } };
  const review = readChatGrantStatus(proposed);
  if (!review.current || !review.outputReview) throw new Error("Missing owned output review");
  expect(review.outputReview.error).not.toBeNull();
  const before = grantState(account), grant = account.get("grant");
  expect(() => approveChatGrantExtension(proposed, review.current!.digest, review.proposed.digest, review.outputReview!.digest)).toThrow();
  expect(grantState(account)).toEqual(before);
  expect(account.get("grant")).toBe(grant);
  expect(account.get("model_budget_breached")).toBe("1");
});

test("stale, mismatched, decreasing and invalid grants cannot publish", () => {
  const value = config(), account = open(value), proposed = nextGrant(value);
  const review = readChatGrantStatus(proposed);
  if (!review.current) throw new Error("Missing fixture grant");
  const before = grantState(account), grant = account.get("grant");
  const rejected = [
    { ...value, budget: { ...value.budget, maxRequests: 19 } },
    { ...value, budget: { ...value.budget, maxOutputTokens: 4095 } },
    { ...value, budget: { ...value.budget, maxTotalTokens: 99999 } },
    { ...value, budget: { ...value.budget, maxRequests: NaN } },
    { ...value, budget: { ...value.budget, maxTotalTokens: Infinity } },
    { ...value, budget: { ...value.budget, maxRequests: 1.5 } },
    { ...value, budget: { ...value.budget, maxTotalTokens: Number.MAX_SAFE_INTEGER + 1 } },
    { ...value, budget: { ...value.budget, maxOutputTokens: 100001 } },
    { ...value, budget: { ...value.budget, pricing: { inputPerMillion: 1, outputPerMillion: 2 } } },
    { ...value, provider: "other" } as unknown as ChatConfig,
    value,
  ];
  for (const candidate of rejected) expect(() => approve(candidate)).toThrow();
  expect(() => approveChatGrantExtension(proposed, "0".repeat(64), review.proposed.digest)).toThrow("Stale");
  expect(() => approveChatGrantExtension(proposed, review.current.digest, "0".repeat(64))).toThrow("proposed");
  expect(() => approveChatGrantExtension(proposed, "invalid", review.proposed.digest)).toThrow("digests");
  expect(grantState(account)).toEqual(before);
  expect(account.get("grant")).toBe(grant);
  approveChatGrantExtension(proposed, review.current.digest, review.proposed.digest);
  expect(() => approveChatGrantExtension(proposed, review.current.digest, review.proposed.digest)).toThrow("Stale");
  const priced = config(); priced.budget = { ...priced.budget, pricing: { inputPerMillion: 1, outputPerMillion: 2 }, maxCostUsd: 10 }; const pricedAccount = open(priced);
  const pricedBefore = grantState(pricedAccount), pricedGrant = pricedAccount.get("grant");
  for (const budget of [
    { ...priced.budget, maxRequests: 21, maxCostUsd: 9 },
    { ...priced.budget, maxRequests: 21, maxCostUsd: undefined },
    { ...priced.budget, maxRequests: 21, pricing: { inputPerMillion: 2, outputPerMillion: 2 } },
  ]) expect(() => approve({ ...priced, budget })).toThrow();
  expect(grantState(pricedAccount)).toEqual(pricedBefore);
  expect(pricedAccount.get("grant")).toBe(pricedGrant);
});

test("approval event failure atomically rolls back the grant update", () => {
  const value = config(), account = open(value), proposed = nextGrant(value);
  const before = grantState(account), grant = account.get("grant");
  account.db.exec("CREATE TRIGGER deny_grant_event BEFORE INSERT ON events WHEN NEW.kind='interactive_grant_extended' BEGIN SELECT RAISE(ABORT,'owned event failure'); END");
  expect(() => approve(proposed)).toThrow("owned event failure");
  expect(grantState(account)).toEqual(before);
  expect(account.get("grant")).toBe(grant);
});

test("two concurrent CAS approval processes publish exactly once", async () => {
  const value = config(), account = open(value), proposed = nextGrant(value);
  const review = readChatGrantStatus(proposed);
  if (!review.current) throw new Error("Missing fixture grant");
  const program = `
    import { approveChatGrantExtension } from ${JSON.stringify(join(ROOT, "harness/src/chat-store.ts"))};
    const [config, oldDigest, newDigest] = JSON.parse(process.argv[1]);
    console.log("ready");
    await Bun.stdin.text();
    try { const result = approveChatGrantExtension(config, oldDigest, newDigest); console.log(JSON.stringify({ approved: true, grantDigest: result.grantDigest })); }
    catch { console.log(JSON.stringify({ approved: false })); process.exitCode = 2; }
  `;
  const children = [0, 1].map(() => Bun.spawn([process.execPath, "--no-env-file", "--no-install", "--config=/dev/null", "--eval", program, JSON.stringify([proposed, review.current!.digest, review.proposed.digest])], {
    cwd: ROOT, stdin: "pipe", stdout: "pipe", stderr: "pipe", env: { HOME: account.dir, TMPDIR: account.dir, LANG: "C" },
  }));
  const timer = setTimeout(() => { for (const child of children) child.kill("SIGKILL"); }, 30_000);
  try {
    await Promise.all(children.map(async child => {
      const reader = child.stdout.getReader(), decoder = new TextDecoder(); let ready = "";
      try { while (!ready.includes("\n")) { const next = await reader.read(); if (next.done) throw new Error("Approval child exited before its barrier"); ready += decoder.decode(next.value, { stream: true }); } }
      finally { reader.releaseLock(); }
      if (ready !== "ready\n") throw new Error("Approval child did not reach its input barrier");
    }));
    for (const child of children) child.stdin.end();
    const results = await Promise.all(children.map(async child => {
      const decoder = new TextDecoder(); let stdout = "";
      for await (const chunk of child.stdout) stdout += decoder.decode(chunk, { stream: true });
      stdout += decoder.decode();
      const [stderr, exitCode] = await Promise.all([new Response(child.stderr).text(), child.exited]);
      if (stderr) throw new Error(`Approval child failed before its result: ${stderr.slice(-1000)}`);
      const result = JSON.parse(stdout.trim()) as { approved: boolean; grantDigest?: string }; return { ...result, exitCode };
    }));
    expect(results.filter(result => result.approved)).toHaveLength(1);
    expect(results.map(result => result.exitCode).sort()).toEqual([0, 2]);
    expect(readChatGrantStatus(proposed).current?.digest).toBe(review.proposed.digest);
    const events = account.db.query("SELECT data FROM events WHERE kind='interactive_grant_extended'").all();
    expect(events).toHaveLength(1);
    expect(account.get("generation")).toBe(String(account.generation));
  } finally {
    clearTimeout(timer);
    for (const child of children) if (child.exitCode === null) child.kill("SIGKILL");
    await Promise.all(children.map(child => child.exited));
  }
}, 40_000);

test("actual grant CLI status is read-only and approval denies non-TTY", async () => {
  const value = config(), account = open(value), proposed = nextGrant(value);
  const configPath = join(STATE, "tmp", `${newId("grant-cli")}.json`); cleanup.push(configPath); writeJson(configPath, proposed);
  const before = grantState(account), grant = account.get("grant"), review = readChatGrantStatus(proposed);
  if (!review.current) throw new Error("Missing fixture grant");
  for (const command of ["chat-grant-status", "chat-grant-approve"]) {
    const args = command.endsWith("approve") ? ["--expected-old", review.current.digest, "--proposed-new", review.proposed.digest] : [];
    const child = Bun.spawn([join(ROOT, "harness/devox"), "--bun", process.execPath, command, "--config", configPath, ...args], {
      cwd: ROOT, stdin: "ignore", stdout: "pipe", stderr: "pipe", env: { HOME: account.dir, TMPDIR: account.dir, LANG: "C", PATH: dirname(process.execPath) },
    });
    const [stdout, stderr, exitCode] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
    if (command === "chat-grant-status") {
      expect(exitCode).toBe(0);
      expect(JSON.parse(stdout)).toMatchObject({ current: { digest: review.current.digest }, proposed: { digest: review.proposed.digest }, generation: account.generation });
    } else {
      expect(exitCode).toBe(1);
    }
  }
  expect(grantState(account)).toEqual(before);
  expect(account.get("grant")).toBe(grant);
}, 30_000);
