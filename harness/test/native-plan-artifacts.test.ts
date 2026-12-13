import { expect, test } from "bun:test";
import { join } from "node:path";
import { ROOT } from "../src/paths";

const linuxTest = process.platform === "linux" ? test : test.skip;
linuxTest("actual native cancellation preserves plan artifacts, workspace authority and future execution", async () => {
  const child = Bun.spawn([process.execPath, "--no-env-file", "--no-install", "--config=/dev/null",
    join(ROOT, "harness/test/helpers/native-plan-artifacts.ts")], {
    cwd: ROOT, stdin: "ignore", stdout: "pipe", stderr: "pipe",
    env: { PATH: "/usr/local/bin:/usr/bin:/bin", LANG: "C" }, timeout: 75000,
  });
  try {
    const [stdout, stderr, code] = await Promise.all([
      new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited,
    ]);
    if (code !== 0) throw new Error(`Actual native plan artifact regression failed: ${stderr.slice(-6000)}`);
    const prefix = "NATIVE_PLAN_ARTIFACT_RESULT ";
    const line = stdout.split("\n").find(value => value.startsWith(prefix));
    if (!line) throw new Error("No actual native plan artifact result");
    const result: unknown = JSON.parse(line.slice(prefix.length));
    expect(result).toMatchObject({ privatePlanWriteReadHashlineEdit: true, workspaceWriteDenied: true,
      unknownDeviceDenied: true, operatorAuthoredPlan: true, modelGeneratedPlan: false,
      realProviderInferenceExecuted: false, cleanupConfirmed: true,
      nativePlanReviewValidated: { planFilePath: "local://PLAN.md", planExists: true },
      nativeUserBashCancelled: true, cancellationOwnerAndDescendantsReaped: true,
      replacementProvenanceVisibleAtSettlement: true,
      privatePlanAndWorkspaceReadAfterCancellation: true,
      nativeUserBashAfterCancellation: true, sameNativeSessionAndArtifactRoot: true,
      ownedProcCancellationRecovered: true, staleOwnedProcDenied: true,
      cancelledCommandExecutions: 1, cancelledServiceExecutions: 1,
      modelTransportAttempts: 0 });
  } finally {
    if (child.exitCode === null) child.kill("SIGKILL");
    await child.exited;
  }
}, 80000);
