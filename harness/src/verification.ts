import { createServer } from "node:net";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { inside, newId, readProject, ROOT, writeJson } from "./paths";
import { publicConfig } from "./config";
import type { RunConfig } from "./types";

const NETWORK_FILES = new Set(["boundaries.test.ts", "denial-evidence.test.ts", "integrity.test.ts"]);
export function verificationTests(mode: "offline" | "full"): string[] {
  return readdirSync(inside("harness/test")).filter(file => file.endsWith(".test.ts") && (mode === "full" || !NETWORK_FILES.has(file))).sort().map(file => `harness/test/${file}`);
}
export function doctor(config?: RunConfig): Record<string, unknown> {
  const packages = ["pi-coding-agent", "pi-agent-core", "pi-ai", "omptype"].map(name => {
    try {
      const installed = JSON.parse(readProject(`harness/node_modules/@oh-my-pi/${name}/package.json`)).version;
      return { name, expected: "18.12.6", installed, ok: installed === "18.12.6" };
    } catch { return { name, expected: "18.12.6", installed: null, ok: false }; }
  });
  const refs = config ? [...new Set(config.actors.flatMap(actor => actor.session ? [actor.session.login, actor.session.refresh, actor.session.logout].flatMap(endpoint => Object.values(endpoint?.bodyEnv ?? {})) : actor.tokenEnv ? [actor.tokenEnv] : []).concat(config.model?.apiKeyEnv ? [config.model.apiKeyEnv] : []))] : [];
  return { schemaVersion: 1, kind: "project-local-harness-doctor", runtime: { bun: Bun.version, executable: process.execPath, platform: process.platform, arch: process.arch }, packages,
    credentials: refs.map(reference => ({ reference, present: Boolean(process.env[reference]) })), configuration: config ? publicConfig(config) : null,
    readyForConfiguredRun: packages.every(item => item.ok) && refs.every(reference => Boolean(process.env[reference])), modelOrTargetCalls: 0,
    limitations: ["Credential presence is not authentication proof; no target, model or login is contacted.", "Package pins are checked locally; GPU is not required.", "Provider/model weights and remote state require actual separately configured experiments."] };
}
export async function probeLoopback(): Promise<{ available: boolean; code: string | null; message: string }> {
  return new Promise(resolve => {
    const server = createServer(); let done = false;
    const finish = (available: boolean, code: string | null, message: string): void => { if (done) return; done = true; clearTimeout(timer); try { server.close(); } catch {} resolve({ available, code, message }); };
    const timer = setTimeout(() => finish(false, "TIMEOUT", "Loopback listener preflight timed out"), 2000);
    server.once("error", error => finish(false, (error as NodeJS.ErrnoException).code ?? "LISTEN_FAILED", "Loopback listener is unavailable in this execution environment"));
    try { server.listen(0, "127.0.0.1", () => finish(true, null, "Loopback listener preflight passed")); }
    catch (error) { finish(false, (error as NodeJS.ErrnoException).code ?? "LISTEN_FAILED", "Loopback listener is unavailable in this execution environment"); }
  });
}
export async function runVerification(mode: "offline" | "full" = "offline"): Promise<Record<string, any>> {
  const id = newId("verification"), dir = inside(`.state/harness/verification/${id}`);
  const loopback = mode === "full" ? await probeLoopback() : null;
  const selectedMode = loopback?.available ? "full" : "offline";
  const selected = verificationTests(selectedMode);
  const available = verificationTests("full"), omitted = available.filter(file => !selected.includes(file));
  const child = Bun.spawn([process.execPath, "test", ...selected.map(file => `./${file}`)], { cwd: ROOT, env: { ...process.env }, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
  const [stdout, stderr, exitCode] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
  const log = stdout + stderr;
  const parsed = { passed: Number(/\b(\d+) pass\b/.exec(log)?.[1] ?? 0), failed: Number(/\b(\d+) fail\b/.exec(log)?.[1] ?? 0), assertions: Number(/\b(\d+) expect\(\)/.exec(log)?.[1] ?? 0) };
  const result = { schemaVersion: 1, kind: "harness-verification", id, requestedMode: mode, executedMode: selectedMode, status: exitCode !== 0 || parsed.failed !== 0 || parsed.passed === 0 ? "failed" : mode === "full" && !loopback?.available ? "environment-blocked" : "passed",
    tests: { files: selected, exitCode, ...parsed }, loopback, actualProviderExperiment: "not-run", gpuRequired: false,
    testSelection: { availableFiles: available.length, executedFiles: selected.length, excludedFiles: omitted, exclusionReason: omitted.length ? "requires-loopback-listener" : null, lineCoverageMeasured: false, branchCoverageMeasured: false },
    sourcePolicy: "Offline injected fixtures verify protocol/control paths, not live HTTP or LLM discovery ability.", artifact: `.state/harness/verification/${id}/result.json` };
  const { writeAtomic } = await import("./paths"); writeAtomic(join(dir, "tests.log"), log); writeJson(join(dir, "result.json"), result);
  return result;
}
