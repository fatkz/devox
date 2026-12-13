import { expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { directory, newId, ROOT } from "../src/paths";

const nativeTest = process.platform === "linux" ? test : test.skip;

async function scenario(name: string): Promise<Record<string, unknown>> {
  const scope = directory(`.state/harness/tests/${newId("native_ownership")}`);
  const child = Bun.spawn([
    process.execPath, "--no-env-file", "--no-install", "--config=/dev/null",
    join(ROOT, "harness/test/helpers/native-model-ownership.ts"), name, scope,
  ], {
    cwd: ROOT, stdin: "ignore", stdout: "pipe", stderr: "pipe", timeout: name === "task-scout" ? 45_000 : 30_000,
    env: { PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", HOME: directory(join(scope, "bootstrap-home")), LANG: "C" },
  });
  try {
    const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
    if (code !== 0) throw new Error(`Native ownership scenario ${name} failed: ${stderr.slice(-6000)}`);
    const prefix = "NATIVE_OWNERSHIP_RESULT ";
    const line = stdout.split("\n").find(value => value.startsWith(prefix));
    if (!line) throw new Error("Native ownership scenario produced no result");
    const value: unknown = JSON.parse(line.slice(prefix.length));
    if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid native ownership result");
    expect(value).toMatchObject({ provenance: "owned-http-and-native-sdk-engineering", providerInferenceExecuted: false, externalFetches: 0 });
    return value;
  } finally {
    try { if (child.exitCode === null) child.kill("SIGKILL"); await child.exited; }
    finally { rmSync(scope, { recursive: true, force: true }); }
  }
}

test("actual SDK auto-learn capture retains Main ownership and its revoked context cannot dispatch", async () => {
  const value = await scenario("capture");
  expect(value).toMatchObject({ automaticCaptureSettled: true, capturedPurpose: "memory", sameParentOwnership: true, physicalAttempts: 2, revokedCapturedContextDispatched: false });
}, 40_000);

test("actual native parent child and helper exhaust one shared authority without a fresh child grant", async () => {
  const value = await scenario("children");
  expect(value).toMatchObject({ nativeChildAndHelperSettled: true, singleAuthorityExhausted: true, physicalAttempts: 3, requestCap: 3 });
}, 40_000);

nativeTest("actual native task scout inherits selected max rather than its medium default", async () => {
  const value = await scenario("task-scout");
  expect(value).toMatchObject({
    actualNativeTask: true, scoutReplySettled: true, readonlyCapabilitySubset: true,
    rootDefaultThinking: "medium", childWireThinking: "max", childServedThinking: "max",
    resultThinking: "max", nativeProgressObserved: true, configurationUpdateObserved: true,
    sharedParentAttribution: true, singleAuthorityExhausted: true,
    physicalAttempts: 4, requestCap: 4,
  });
}, 55_000);

test("native disposal closes early and late OS resources preserves both failures and fences late inference", async () => {
  const value = await scenario("disposers");
  expect(value).toMatchObject({ earlyAndLateResourcesClosed: true, bothFailuresPreserved: true, disposedOwnerDispatched: false, persistedExitReason: "sigint", physicalAttempts: 1 });
}, 40_000);
