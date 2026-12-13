#!/usr/bin/env bun
import { isolateProcess } from "./paths";
import { options, required } from "./cli-options";

const args = process.argv.slice(2);
const [command = "chat", ...rest] = args;
let ownsNativeProcess = false;

try {
  isolateProcess();

  if (command === "workbench-doctor") {
    // Do not import commands/controller/SDK for the default setup inspection.
    const { launchWorkbenchDoctor } = await import("./workbench-doctor");
    try {
      await launchWorkbenchDoctor(rest);
    } catch {
      // Do not repeat arbitrary argv or underlying credential/server errors.
      console.error(JSON.stringify({
        status: "failed",
        code: "invalid-workbench-doctor-invocation",
        help: "workbench-doctor [--config <chat.json>] [--data-config <run.json>] [--probe-worker true] [--verify-data true] [--control-path <private-socket>]",
      }));
      process.exitCode = 2;
    }
  } else if (["chat", "chat-login", "chat-auth-status", "chat-auth-refresh", "chat-logout", "chat-grant-status", "chat-grant-approve"].includes(command)) {
    if (Bun.version !== "1.4.2") {
      throw new Error("The native workbench requires the pinned Bun 1.4.2 runtime");
    }

    if (command === "chat-grant-status" || command === "chat-grant-approve") {
      if (rest.length === 1 && rest[0] === "--help") {
        console.log(command === "chat-grant-status"
          ? "chat-grant-status [--config <private-chat.json>]"
          : "chat-grant-approve [--config <proposed-private-chat.json>] --expected-old <sha256> --proposed-new <sha256> [--output-review <current-review-sha256>]");
        console.log("This-machine existing private store only; status is offline/read-only, approval requires an exact real-terminal confirmation. No reset, remote approval, provider request or generation advance.");
      } else {
        const opts = options(rest, command === "chat-grant-status" ? ["--config"] : ["--config", "--expected-old", "--proposed-new", "--output-review"]);
        const entry = await import("./chat-entry");
        if (command === "chat-grant-status") entry.launchChatGrantStatus(opts["--config"]);
        else await entry.launchChatGrantApprove({
          configPath: opts["--config"],
          expectedOldDigest: required(opts, "--expected-old"),
          proposedNewDigest: required(opts, "--proposed-new"),
          outputReviewDigest: opts["--output-review"],
        });
      }
    } else if (command === "chat") {
      const opts = options(rest, [
        "--config", "--workspace", "--session", "--continue",
      ]);
      if (
        opts["--continue"] !== undefined &&
        opts["--continue"] !== "true"
      ) {
        throw new Error("--continue accepts true");
      }

      // Static patch-content checks only; no provider or worker is started.
      const { requireWorkbenchRuntime } =
        await import("./workbench-doctor");
      requireWorkbenchRuntime();

      // This module deliberately has no eager SDK imports.
      const { launchChat } = await import("./chat-entry");
      ownsNativeProcess = true;
      await launchChat({
        configPath: opts["--config"],
        workspace: opts["--workspace"],
        session: opts["--session"],
        continueRecent: opts["--continue"] === "true",
      });
      // The CLI owns the process; the reusable host has already completed its
      // strict cleanup. Finalize native global resources before exiting.
      const { postmortem } = await import("@oh-my-pi/pi-utils");
      await postmortem.quit(0);
    } else {
      const opts = options(rest, ["--config"]);
      const entry = await import("./chat-entry");
      if (command === "chat-login") await entry.launchChatLogin(opts["--config"]);
      else if (command === "chat-auth-status") await entry.launchChatAuthStatus(opts["--config"]);
      else if (command === "chat-auth-refresh") await entry.launchChatAuthRefresh(opts["--config"]);
      else await entry.launchChatLogout(opts["--config"]);
    }
  } else {
    const { main } = await import("./commands");
    await main(args);
  }
} catch (error) {
  console.error(JSON.stringify({
    status: "failed",
    error: error instanceof Error ? error.message : String(error),
  }));
  process.exitCode = 1;
  if (ownsNativeProcess) {
    // Failed strict cleanup must remain exit 1, without retaining SDK workers.
    const { postmortem } = await import("@oh-my-pi/pi-utils");
    await postmortem.quit(1);
  }
}
