import { join } from "node:path";
import { createInterface, emitKeypressEvents, type Key } from "node:readline";
import { approveChatGrantExtension, ChatAccount, privateChatProfile, readChatGrantStatus } from "./chat-store";
import { parseChatConfig, workspacePath } from "./chat-config";
import { directory, readProject } from "./paths";

export interface ChatEntryOptions {
  configPath?: string;
  workspace?: string;
  session?: string;
  continueRecent?: boolean;
}

function loadChatConfig(configPath?: string, options: { createWorkspace?: boolean } = {}) {
  const path = configPath ?? `harness/configs/interactive-${process.platform === "linux" ? "linux" : "macos-local"}.json`;
  return parseChatConfig(JSON.parse(readProject(path)), options);
}

export function bootstrapProfile(profile: { agentDir: string }): void {
  process.env.PI_CODING_AGENT_DIR = profile.agentDir;
  process.env.PI_REQ_DEBUG = "0";
  process.env.PI_CODEX_DEBUG = "0";
  process.env.PI_REQUEST_COMPRESSION = "0";
  process.chdir(directory(join(profile.agentDir, "bootstrap")));
}

function requireOperatorTerminal(): void {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    throw new Error("Private account mutations require a real operator terminal");
  }
}

/** Inspect only this machine's selected existing store; never connect to a VM or provider. */
export function launchChatGrantStatus(configPath?: string): void {
  console.log(JSON.stringify(readChatGrantStatus(loadChatConfig(configPath, { createWorkspace: false })), null, 2));
}

export interface ChatGrantApprovalOptions {
  configPath?: string;
  expectedOldDigest: string;
  proposedNewDigest: string;
  outputReviewDigest?: string;
}

/** Actual terminal confirmation precedes the atomic existing-store CAS. */
export async function launchChatGrantApprove(options: ChatGrantApprovalOptions): Promise<void> {
  requireOperatorTerminal();
  const config = loadChatConfig(options.configPath, { createWorkspace: false });
  const status = readChatGrantStatus(config);
  if (!status.current) throw new Error("Existing spending account is missing; approval cannot create or reset it");
  if (status.current.digest !== options.expectedOldDigest) throw new Error("Stale expected-old grant digest; inspect the current store first");
  if (status.proposed.digest !== options.proposedNewDigest) throw new Error("The proposed grant digest differs from the selected configuration");
  if (status.extensionError) throw new Error(status.extensionError);
  if (status.outputReview) {
    if (options.outputReviewDigest !== status.outputReview.digest) throw new Error("Provide the exact current --output-review digest to acknowledge the observed output-only overrun");
    if (status.outputReview.error) throw new Error(status.outputReview.error);
  } else if (options.outputReviewDigest !== undefined) throw new Error("No output boundary violation requires this review");
  console.log(JSON.stringify(status, null, 2));
  process.stdout.write("This approves a cumulative extension of this machine's existing store, not a reset or a new ledger.\n");
  if (config.worker.kind === "ssh-linux") process.stdout.write("This is the local coordination store. Approve the actual VM authority separately on that machine; this command does not connect to it.\n");
  const { promptLine } = await import("@oh-my-pi/pi-coding-agent/cli/oauth-terminal");
  const terminal = createInterface({ input: process.stdin, output: process.stdout });
  const confirmation = `APPROVE ${status.proposed.digest}${status.outputReview ? ` REVIEW ${status.outputReview.digest}` : ""}`;
  try {
    const answer = await promptLine(terminal, `Type ${confirmation} to extend this existing store: `);
    if (answer !== confirmation) throw new Error("Grant approval cancelled; no grant was changed");
    console.log(JSON.stringify(approveChatGrantExtension(config, options.expectedOldDigest, options.proposedNewDigest, options.outputReviewDigest), null, 2));
  } finally { terminal.close(); }
}

export async function launchChat(options: ChatEntryOptions = {}): Promise<void> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    throw new Error("Interactive chat requires a real terminal. Use --help for automation commands.");
  }
  if (options.session && options.continueRecent) {
    throw new Error("Choose an explicit session or the most recent session, not both");
  }
  const config = loadChatConfig(options.configPath);
  if (options.workspace) {
    const workspace = workspacePath(options.workspace);
    if (config.worker.kind === "ssh-linux" && workspace !== config.workspace) {
      throw new Error("Changing a remote workspace requires an explicit config binding its Linux source workspace");
    }
    config.workspace = workspace;
  }
  const account = new ChatAccount(config);
  bootstrapProfile(account);
  try {
    const { startInteractive } = await import("./interactive-host");
    await startInteractive(config, account, {
      configPath: options.configPath,
      session: options.session,
      continueRecent: options.continueRecent,
    });
  } catch (error) {
    account.close();
    throw error;
  }
}

/** Offline, redacted and usable without a TTY; no spending account is opened. */
export async function launchChatAuthStatus(configPath?: string): Promise<void> {
  const config = loadChatConfig(configPath);
  bootstrapProfile(privateChatProfile(config));
  const { openPrivateProviderAuth } = await import("./private-auth");
  const auth = await openPrivateProviderAuth(config);
  try { console.log(JSON.stringify(await auth.status())); }
  finally { await auth.close(); }
}

/** Explicit operator-only OAuth login. No model, target, VM or spending account. */
export async function launchChatLogin(configPath?: string): Promise<void> {
  requireOperatorTerminal();
  const config = loadChatConfig(configPath);
  bootstrapProfile(privateChatProfile(config));
  const { openPrivateProviderAuth } = await import("./private-auth");
  const { promptLine } = await import("@oh-my-pi/pi-coding-agent/cli/oauth-terminal");
  const { openPath } = await import("@oh-my-pi/pi-coding-agent/utils/open");
  const auth = await openPrivateProviderAuth(config);
  const terminal = createInterface({ input: process.stdin, output: process.stdout });
  const abort = new AbortController();
  const wasRaw = process.stdin.isRaw;
  const wasPaused = process.stdin.isPaused();
  const cancel = () => abort.abort();
  const keypress = (_text: string, key: Key) => {
    if (key.name === "escape" || key.ctrl && key.name === "c") cancel();
  };
  const ask = (signal?: AbortSignal) => promptLine(
    terminal,
    "Paste the authorization code or callback URL: ",
    signal ? AbortSignal.any([abort.signal, signal]) : abort.signal,
  );
  try {
    emitKeypressEvents(process.stdin, terminal);
    process.stdin.setRawMode(true);
    process.stdin.on("keypress", keypress);
    process.on("SIGINT", cancel);
    terminal.on("SIGINT", cancel);
    terminal.on("close", cancel);

    const status = await auth.login({
      signal: abort.signal,
      onAuth(info) {
        // Operator-only authorization material; never persist or forward it.
        process.stdout.write(`\nOpen this authorization URL in your browser:\n${info.url}\n`);
        if (info.launchUrl) {
          process.stdout.write(`Local shortcut on this machine: ${info.launchUrl}\n`);
        }
        if (process.platform === "darwin") openPath(info.url);
      },
      onProgress() {
        // Do not echo native free-text errors, identities, tokens or device codes.
        process.stdout.write("Private authorization in progress.\n");
      },
      onPrompt(prompt) {
        if (prompt.secret) throw new Error("Secret API-key prompts are not enabled for the Codex subscription profile");
        return ask();
      },
      onManualCodeInput: ask,
    });
    process.stdout.write("\n");
    console.log(JSON.stringify(status));
  } finally {
    cancel();
    terminal.off("SIGINT", cancel);
    terminal.off("close", cancel);
    process.off("SIGINT", cancel);
    process.stdin.off("keypress", keypress);
    terminal.close();
    process.stdin.setRawMode(Boolean(wasRaw));
    if (wasPaused) process.stdin.pause();
    await auth.close();
  }
}

/** Exact native OAuth refresh; no inference or target request is made. */
export async function launchChatAuthRefresh(configPath?: string): Promise<void> {
  requireOperatorTerminal();
  const config = loadChatConfig(configPath);
  bootstrapProfile(privateChatProfile(config));
  const { openPrivateProviderAuth } = await import("./private-auth");
  const auth = await openPrivateProviderAuth(config);
  const abort = new AbortController();
  const cancel = () => abort.abort();
  process.on("SIGINT", cancel);
  try { console.log(JSON.stringify(await auth.refresh(abort.signal))); }
  finally {
    process.off("SIGINT", cancel);
    await auth.close();
  }
}

/** Local private-store logout, not a claim of provider-side grant revocation. */
export async function launchChatLogout(configPath?: string): Promise<void> {
  requireOperatorTerminal();
  const config = loadChatConfig(configPath);
  bootstrapProfile(privateChatProfile(config));
  const { openPrivateProviderAuth } = await import("./private-auth");
  const auth = await openPrivateProviderAuth(config);
  try { console.log(JSON.stringify(await auth.logout())); }
  finally { await auth.close(); }
}
