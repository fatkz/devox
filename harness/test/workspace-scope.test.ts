import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import { AsyncJobManager } from "@oh-my-pi/pi-coding-agent/async/job-manager";
import { WaitTool, type ToolSession } from "@oh-my-pi/pi-coding-agent/tools";
import { Settings } from "@oh-my-pi/pi-coding-agent/config/settings";
import { createWorkspaceTools, type WorkspaceTools } from "../src/workspace-tools";
import {
	WorkspaceJobBridge,
	type WorkspaceJobEvent,
	type WorkspacePrivateGrant,
} from "../src/workspace-scope";
import { spawnIsolatedWorker, type IsolatedWorker } from "../src/worker-isolation";

const roots: string[] = [];
const adapters: WorkspaceTools[] = [];
const managers: AsyncJobManager[] = [];
const nativeTest = process.platform === "linux" ? test : test.skip;

afterEach(async () => {
	const failures: unknown[] = [];
	for (const adapter of adapters.splice(0)) try { await adapter.close(); } catch (error) { failures.push(error); }
	for (const manager of managers.splice(0)) try { await manager.dispose(); } catch (error) { failures.push(error); }
	for (const root of roots.splice(0)) try { rmSync(root, { recursive: true, force: true }); } catch (error) { failures.push(error); }
	if (failures.length) throw new AggregateError(failures, "Contained job/protocol fixture cleanup failed");
});

function quote(value: string): string {
	return `'${value.replaceAll("'", "'\\''")}'`;
}

function root(): string {
	const directory = mkdtempSync(join(realpathSync(process.platform === "linux" ? "/var/tmp" : tmpdir()), "workspace-job-test-"));
	roots.push(directory);
	return directory;
}

async function fixture(owner: string, shared?: AsyncJobManager) {
	const workspace = root();
	const privateRoot = root();
	const artifacts = join(privateRoot, "artifacts");
	const memory = join(privateRoot, "memory");
	mkdirSync(artifacts);
	mkdirSync(memory);
	const manager = shared ?? new AsyncJobManager({});
	if (!shared) managers.push(manager);
	const jobs = new WorkspaceJobBridge("test-root", {
		maxJobs: 8,
		maxTimeoutSeconds: 60,
		maxReadySeconds: 10,
	});
	let process: IsolatedWorker | undefined;
	const adapter = await createWorkspaceTools({
		workspace,
		jobs,
		requestTimeoutMs: jobs.ceilings.maxReadySeconds * 2_000,
		spawnWorker: options => (process = spawnIsolatedWorker(options)),
	});
	adapters.push(adapter);
	const sessionId = randomUUID();
	const session: ToolSession = {
		cwd: workspace,
		hasUI: false,
		settings: Settings.isolated({ "launch.enabled": false, "memory.backend": "local" }),
		asyncJobManager: manager,
		getAgentId: () => owner,
		getSessionId: () => sessionId,
		getSessionFile: () => null,
		getSessionSpawns: () => "",
		getArtifactsDir: () => artifacts,
		skills: [],
		activeRules: [],
	};
	const grant: WorkspacePrivateGrant = {
		privateRoot,
		artifactDirectories: [artifacts],
		localArtifactsDirectory: artifacts,
		memoryRoot: memory,
		assertCurrent() {
			if (session.getSessionId?.() !== sessionId) throw new Error("Stale test session");
		},
	};
	await adapter.attachHostSession(session, grant);
	return { workspace, privateRoot, artifacts, manager, jobs, adapter, session, process: process! };
}

async function invoke(adapter: WorkspaceTools, name: string, params: Record<string, unknown>, signal?: AbortSignal) {
	const definition = adapter.tools.find(tool => tool.name === name);
	if (!definition) throw new Error(`Missing native adapter ${name}`);
	return definition.execute(randomUUID(), params, signal, undefined, undefined as never);
}

function nextEvent(jobs: WorkspaceJobBridge, predicate: (event: WorkspaceJobEvent) => boolean, signal: AbortSignal) {
	const pending = Promise.withResolvers<WorkspaceJobEvent>();
	const abort = () => {
		cleanup();
		pending.reject(signal.reason instanceof Error ? signal.reason : new Error("Service event wait cancelled"));
	};
	const unsubscribe = jobs.subscribe(event => {
		if (!predicate(event)) return;
		cleanup();
		pending.resolve(event);
	});
	function cleanup(): void {
		unsubscribe();
		signal.removeEventListener("abort", abort);
	}
	signal.addEventListener("abort", abort, { once: true });
	if (signal.aborted) abort();
	return pending.promise;
}

function record(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === "object" && !Array.isArray(value);
}

async function startHeldService(f: Awaited<ReturnType<typeof fixture>>, name: string, lockName: string, marker: string): Promise<WorkspaceJobEvent> {
	let observed: WorkspaceJobEvent | undefined;
	let last: WorkspaceJobEvent | undefined;
	const unsubscribe = f.jobs.subscribe(event => {
		if (event.service?.name !== name) return;
		last = event;
		if (event.service.readyAt !== undefined && event.text.includes(marker)) observed = event;
	});
	try {
		const result = await invoke(f.adapter, "bash", {
			name,
			pty: false,
			command: heldCommand(lockName, marker),
			ready: { log: marker, timeout: f.jobs.ceilings.maxReadySeconds },
		});
		const service = record(result.details) && record(result.details.service) ? result.details.service : undefined;
		const diagnostic = JSON.stringify({ service, content: result.content, lastEvent: last }).slice(0, 16_384);
		if (result.isError === true || service?.ready !== true || service.state !== "ready" || service.timedOut === true) {
			throw new Error(`Named service ${name} did not become ready: ${diagnostic}`);
		}
		// The worker queues the readiness event before the startup RPC result.
		if (!observed || last?.phase === "terminal") {
			throw new Error(`Named service ${name} lacks a live scoped readiness observation: ${diagnostic}`);
		}
		return observed;
	} finally {
		unsubscribe();
	}
}

const bun = realpathSync(process.execPath);

function expectFileLock(path: string, held: boolean): void {
	const probe = spawnSync("/usr/bin/flock", [
		"--exclusive", "--nonblock", "--conflict-exit-code", "73", "--", path, "/bin/true",
	], { encoding: "utf8", timeout: 5_000 });
	if (probe.error) throw probe.error;
	const expected = held ? 73 : 0;
	if (probe.status !== expected) {
		throw new Error(`POSIX lock probe expected exit ${expected}, received ${probe.signal ?? probe.status}: ${probe.stderr.slice(-4096)}`);
	}
}

function heldCommand(lockName: string, ready: string): string {
	const source = `
		require("node:fs").writeFileSync(${JSON.stringify(`${lockName}.owned`)},"owned");
		console.log(${JSON.stringify(ready)});
		process.stdin.resume();
		process.stdin.on("data",data=>{
			if(/[\\r\\n]/.test(data.toString()))process.exit(7);
		});
	`;
	// flock execs the actual daemon with its locked descriptor inherited.
	// The marker is written only after successful kernel lock acquisition.
	return `/usr/bin/flock --exclusive --nonblock --conflict-exit-code 73 --no-fork -- ${quote(lockName)} ${quote(bun)} --no-env-file --no-install --config=/dev/null -e ${quote(source)}`;
}

nativeTest("native async progress, proc and wait preserve exit 7 and exact executor bytes", async () => {
	const f = await fixture("Main");
	const started = await startHeldService(f, "owned", "held.lock", "SERVICE_READY");
	expect(readFileSync(join(f.workspace, "held.lock.owned"), "utf8")).toBe("owned");

	expectFileLock(join(f.workspace, "held.lock"), true);

	const snapshot = await invoke(f.adapter, "read", { path: `proc://${started.id}` });
	expect(snapshot.content.some(part => part.type === "text" && part.text.includes("SERVICE_READY"))).toBe(true);

	const completion = new AbortController();
	const deadline = setTimeout(() => completion.abort(new Error("Owned service did not finish after stdin")), f.jobs.ceilings.maxReadySeconds * 1_000);
	try {
		const [event, result] = await Promise.all([
			nextEvent(f.jobs, event => event.id === started.id && event.phase === "terminal", completion.signal),
			new WaitTool(f.session).execute("native-wait", {}, completion.signal),
			invoke(f.adapter, "write", { path: `proc://${started.id}`, content: "finish\n" }, completion.signal),
		]);
		expect(event.service?.exitCode).toBe(7);
		expect(result.details?.jobs.some(job => job.id === started.id && job.status === "failed" && job.exitCode === 7)).toBe(true);
	} finally {
		clearTimeout(deadline);
		completion.abort();
	}

	expectFileLock(join(f.workspace, "held.lock"), false);

	const shell = await f.adapter.executeBash("/bin/sh -c 'printf actual-bytes; exit 7'");
	expect(shell.exitCode).toBe(7);
	expect(shell.totalBytes).toBe(Buffer.byteLength("actual-bytes"));
}, 60_000);

nativeTest("owned cancellation reaps a signal-ready process and never controls a sibling scope", async () => {
	const manager = new AsyncJobManager({});
	managers.push(manager);
	const a = await fixture("Main", manager);
	const b = await fixture("Child", manager);
	const event = await startHeldService(a, "cancel-owned", "cancel.lock", "CANCEL_READY");

	await expect(invoke(b.adapter, "read", { path: `proc://${event.id}` })).rejects.toThrow();
	await expect(invoke(b.adapter, "write", { path: `proc://${event.id}/kill` })).rejects.toThrow();

	expectFileLock(join(a.workspace, "cancel.lock"), true);

	await invoke(a.adapter, "write", { path: `proc://${event.id}/kill` });
	expectFileLock(join(a.workspace, "cancel.lock"), false);

	const sibling = await b.adapter.executeBash("printf sibling-alive");
	expect(sibling.output).toContain("sibling-alive");
}, 60_000);

nativeTest("worker death fails an actual running native job rather than reporting successful completion", async () => {
	const f = await fixture("Main");
	const event = await startHeldService(f, "crash-owned", "crash.lock", "CRASH_READY");
	expectFileLock(join(f.workspace, "crash.lock"), true);
	const native = f.manager.getJob(event.id)!;
	f.process.dispose();
	await f.adapter.close();
	await native.promise;
	expect(native.status).toBe("failed");
	expect(native.errorText).toBeDefined();

	expectFileLock(join(f.workspace, "crash.lock"), false);
}, 60_000);

nativeTest("native task wait remains active alongside contained workspace jobs", async () => {
	const f = await fixture("Main");
	const remote = await startHeldService(f, "waiting-service", "wait.lock", "WAIT_READY");
	expectFileLock(join(f.workspace, "wait.lock"), true);
	const task = f.manager.register("task", "actual contained task body", async () => {
		const result = await f.adapter.executeBash("printf task-body");
		if (result.exitCode !== 0) throw new Error(result.output);
		return result.output;
	}, { ownerId: "Main" });

	const waiting = await new WaitTool(f.session).execute("wait-both", {});
	expect(waiting.details?.jobs.some(job => job.id === task && job.status === "completed")).toBe(true);
	expect(f.manager.getJob(remote.id)?.status).toBe("running");
	await invoke(f.adapter, "write", { path: `proc://${remote.id}/kill` });
	expectFileLock(join(f.workspace, "wait.lock"), false);
}, 60_000);

nativeTest("atomic private protocols reject mixed targets, traversal, cfg elevation and service detachment", async () => {
	const f = await fixture("Main");
	writeFileSync(join(f.artifacts, "1.native.log"), "private-owned");
	expect((await invoke(f.adapter, "read", { path: "artifact://1" })).content.some(
		part => part.type === "text" && part.text.includes("private-owned"),
	)).toBe(true);

	for (const path of [
		"artifact://1;/etc/passwd",
		"local://%2e%2e/secret",
		"local://../secret",
		"agent://Main;artifact://1",
		"proc://ws_foreign_1",
	]) {
		await expect(invoke(f.adapter, "read", { path })).rejects.toThrow();
	}
	await expect(invoke(f.adapter, "write", {
		path: "cfg://async.maxJobs",
		content: "100000",
	})).rejects.toThrow();

	const event = await startHeldService(f, "mode-owned", "mode.lock", "MODE_READY");
	expectFileLock(join(f.workspace, "mode.lock"), true);
	for (const content of ["persist", "detached"]) {
		await expect(invoke(f.adapter, "write", {
			path: `proc://${event.id}/mode`,
			content,
		})).rejects.toThrow();
	}
	await invoke(f.adapter, "write", { path: `proc://${event.id}/kill` });
	expectFileLock(join(f.workspace, "mode.lock"), false);
}, 60_000);

