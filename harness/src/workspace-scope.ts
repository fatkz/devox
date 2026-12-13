import { realpath, stat } from "node:fs/promises";
import { isAbsolute, join, relative, sep } from "node:path";
import { randomUUID } from "node:crypto";
import { editInspect } from "@oh-my-pi/pi-natives";
import type { AgentToolResult, AgentToolUpdateCallback } from "@oh-my-pi/pi-agent-core";
import type { ExtensionContext } from "@oh-my-pi/pi-coding-agent";
import {
	AsyncJobManager,
	type AsyncJob,
	type AsyncJobDetails,
} from "@oh-my-pi/pi-coding-agent/async/job-manager";
import type { BashResult } from "@oh-my-pi/pi-coding-agent/exec/bash-executor";
import { Settings } from "@oh-my-pi/pi-coding-agent/config/settings";
import {
	InternalUrlRouter,
	withInternalUrlRouter,
} from "@oh-my-pi/pi-coding-agent/internal-urls/router";
import { AgentRegistry } from "@oh-my-pi/pi-coding-agent/registry/agent-registry";
import { ReadTool, WriteTool, type ToolSession } from "@oh-my-pi/pi-coding-agent/tools";
import { EditTool, getEditStore } from "@oh-my-pi/pi-coding-agent/edit";
import { unwrapHashlineHeaderPath } from "@oh-my-pi/pi-coding-agent/tools/plan-mode-guard";
import { dispatchResolutionDevice, resolutionDeviceUsage } from "@oh-my-pi/pi-coding-agent/tools/resolve";
import type {
	InternalUrl,
	InternalResource,
	ProtocolHandler,
	ResolveContext,
	WriteContext,
} from "@oh-my-pi/pi-coding-agent/internal-urls/types";
import type { DaemonSnapshot } from "@oh-my-pi/pi-tui/tools/daemon";

export interface WorkspaceCeilings {
	maxJobs: number;
	maxTimeoutSeconds: number;
	maxReadySeconds: number;
}

export interface WorkspaceIdentity {
	rootId: string;
	generation: string;
	ownerId: string;
	sessionId: string;
}

/** Canonical positive decimal namespace, including generations with leading zero bits. */
export function workspaceArtifactPrefix(generation: string): string {
	if (!/^[a-f0-9]{32}$/.test(generation)) throw new Error("Invalid workspace generation");
	return `${BigInt(`0x1${generation}`).toString()}00`;
}

export interface WorkspaceConfiguration {
	identity: WorkspaceIdentity;
	ceilings: WorkspaceCeilings;
	artifactPrefix: string;
}

export interface WorkspaceJobEvent {
	type: "workspace-job";
	sequence: number;
	identity: WorkspaceIdentity;
	id: string;
	phase: "registered" | "progress" | "terminal" | "release";
	label: string;
	foreground: boolean;
	status: "running" | "completed" | "failed" | "cancelled";
	text: string;
	details?: AsyncJobDetails;
	nativeResult?: BashResult;
	service?: DaemonSnapshot;
}

export interface WorkspaceProtocolRequest {
	operation: "read" | "write";
	path: string;
	content?: string;
	serviceId?: string;
}

export interface WorkspaceScopeTransport {
	protocol(
		request: WorkspaceProtocolRequest,
		signal?: AbortSignal,
		update?: AgentToolUpdateCallback,
	): Promise<AgentToolResult>;
	/** Returns the native cancellation response only after OS-owned reaping. */
	cancelAndReap(
		request: WorkspaceProtocolRequest,
	): Promise<AgentToolResult>;
}

export interface WorkspacePrivateGrant {
	/** Canonical, app-private root of this caller and its admitted descendants. */
	privateRoot: string;
	artifactDirectories: readonly string[];
	localArtifactsDirectory: string;
	memoryRoot: string;
	/** Must reject stale registry/session/admission generations. */
	assertCurrent(): void;
	resolveSource?(uri: string, signal?: AbortSignal): Promise<InternalResource>;
	readWorkspaceSource?(id: string, params: Record<string, unknown>, signal: AbortSignal | undefined, update: AgentToolUpdateCallback | undefined, context: ExtensionContext): Promise<AgentToolResult>;
}

export interface AtomicWorkspaceUri {
	scheme: string;
	body: string;
	selector: string;
	path: string;
}

interface Terminal {
	status: "completed" | "failed" | "cancelled";
	text: string;
}

interface JobGate {
	promise: Promise<Terminal>;
	resolve(value: Terminal): void;
	reject(error: Error): void;
}

interface Mirror {
	id: string;
	job: AsyncJob;
	gate: JobGate;
	report(text: string, details?: AsyncJobDetails): Promise<void>;
	service?: DaemonSnapshot;
	cancellation?: Promise<AgentToolResult>;
	terminal: boolean;
}

export const WORKSPACE_HOST_SETTINGS = Object.freeze({
	// The host's native wait/proc must never contact a privileged project broker.
	"launch.enabled": false,
	"tools.speculativeExecution.enabled": false,
});

export function workspaceSettings(ceilings: WorkspaceCeilings, services: boolean): Settings {
	return Settings.isolated({
		"edit.mode": "hashline",
		"async.enabled": true,
		"async.maxJobs": ceilings.maxJobs,
		"async.widgets": false,
		"launch.enabled": services,
		"tools.maxTimeout": ceilings.maxTimeoutSeconds,
		"bash.autoBackground.enabled": true,
		"memory.backend": "local",
	});
}

export function parseAtomicWorkspaceUri(value: unknown): AtomicWorkspaceUri {
	if (
		typeof value !== "string" ||
		value.length > 8192 ||
		/[\s;\\%?#\x00-\x1f\x7f]/.test(value)
	) {
		throw new Error("Host protocol delegation requires one unencoded atomic URI");
	}
	const parts = InternalUrlRouter.instance().split(value);
	const match = /^([a-z]+):\/\/(.*)$/.exec(parts.path);
	if (!match || match[2].includes("://")) throw new Error("Invalid atomic internal URI");
	const body = match[2];
	if (body && body.split("/").some(part => !part || part === "." || part === "..")) {
		throw new Error("Internal URI traversal or empty path segment denied");
	}
	if (/[,*[\]{}]/.test(body)) throw new Error("Host protocol glob/list delegation denied");
	const selectorPattern =
		/^(?:(?:raw|conflicts|-?\d+(?:[-+]\d+)?(?:,\d+(?:[-+]\d+)?)*)(?::(?:raw|conflicts|-?\d+(?:[-+]\d+)?(?:,\d+(?:[-+]\d+)?)*))*)$/;
	if (parts.sel !== undefined && !selectorPattern.test(parts.sel)) {
		throw new Error("Unsupported host read selector");
	}
	return {
		scheme: match[1],
		body,
		selector: parts.sel === undefined ? "" : `:${parts.sel}`,
		path: parts.path,
	};
}

async function requireContained(root: string, candidate: string, creatable = false): Promise<string> {
	let current = candidate;
	for (;;) {
		try {
			const resolved = await realpath(current);
			const rel = relative(root, resolved);
			if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
				throw new Error("Protocol target escapes the caller's private tree");
			}
			return candidate;
		} catch (error) {
			if (!creatable || !(error && typeof error === "object" && "code" in error && error.code === "ENOENT")) {
				throw error;
			}
			const parent = join(current, "..");
			if (parent === current) throw new Error("No contained parent for protocol write");
			current = parent;
		}
	}
}

export class WorkspaceJobBridge {
	readonly generation = randomUUID().replaceAll("-", "");
	readonly artifactPrefix: string;
	readonly jobPrefix: string;
	readonly ceilings: WorkspaceCeilings;

	#identity: WorkspaceIdentity | undefined;
	#session: ToolSession | undefined;
	#grant: WorkspacePrivateGrant | undefined;
	#transport: WorkspaceScopeTransport | undefined;
	#manager: AsyncJobManager | undefined;
	#sequence = 0;
	#failure: Error | undefined;
	#retiring = false;
	#active = new Map<string, Mirror>();
	#mirrors = new WeakMap<AsyncJob, Mirror>();
	#listeners = new Set<(event: WorkspaceJobEvent) => void>();

	constructor(readonly rootId: string, ceilings: WorkspaceCeilings) {
		for (const [key, value] of Object.entries(ceilings)) {
			if (!Number.isSafeInteger(value) || value <= 0) throw new Error(`Invalid workspace ceiling: ${key}`);
		}
		this.ceilings = Object.freeze({ ...ceilings });
		this.artifactPrefix = workspaceArtifactPrefix(this.generation);
		this.jobPrefix = `ws_${this.generation}_`;
	}

	connect(transport: WorkspaceScopeTransport): void {
		if (this.#transport) throw new Error("Workspace transport already connected");
		this.#transport = transport;
	}

	async attach(session: ToolSession, grant: WorkspacePrivateGrant): Promise<WorkspaceConfiguration> {
		if (this.#session) {
			if (this.#session !== session) throw new Error("Workspace scope cannot be rebound to another native session");
			return this.configuration();
		}
		const ownerId = session.getAgentId?.();
		const sessionId = session.getSessionId?.();
		if (!ownerId || !sessionId || !session.asyncJobManager || !this.#transport) {
			throw new Error("Workspace attachment requires the actual native owner, session and root job manager");
		}
		grant.assertCurrent();
		const root = await realpath(grant.privateRoot);
		if (root !== grant.privateRoot) throw new Error("Private caller root must be canonical");
		for (const directory of [
			...grant.artifactDirectories,
			grant.localArtifactsDirectory,
			grant.memoryRoot,
		]) {
			await requireContained(root, directory);
		}
		this.#identity = { rootId: this.rootId, generation: this.generation, ownerId, sessionId };
		this.#session = session;
		this.#manager = session.asyncJobManager;
		this.#grant = grant;
		return this.configuration();
	}

	configuration(): WorkspaceConfiguration {
		this.assertCurrent();
		return {
			identity: { ...this.#identity! },
			ceilings: { ...this.ceilings },
			artifactPrefix: this.artifactPrefix,
		};
	}

	assertCurrent(): void {
		if (this.#retiring) throw new Error('Workspace scope is retiring');
		if (this.#failure) throw this.#failure;
		if (!this.#session || !this.#identity || !this.#grant) throw new Error("Workspace scope is not attached");
		if (
			this.#session.isDisposed?.() ||
			this.#session.getAgentId?.() !== this.#identity.ownerId ||
			this.#session.getSessionId?.() !== this.#identity.sessionId
		) {
			throw new Error("Workspace native session generation changed");
		}
		this.#grant.assertCurrent();
	}

	subscribe(listener: (event: WorkspaceJobEvent) => void): () => void {
		this.#listeners.add(listener);
		return () => { this.#listeners.delete(listener); };
	}

	accept(event: WorkspaceJobEvent): void {
		this.assertCurrent();
		const identity = this.#identity!;
		if (
			event.sequence !== ++this.#sequence ||
			event.identity.rootId !== identity.rootId ||
			event.identity.generation !== identity.generation ||
			event.identity.ownerId !== identity.ownerId ||
			event.identity.sessionId !== identity.sessionId ||
			!event.id.startsWith(this.jobPrefix)
		) {
			throw new Error("Workspace job identity or sequence mismatch");
		}
		const manager = this.#manager!;
		let job = manager.getJob(event.id);
		let mirror = job ? this.#mirrors.get(job) : undefined;

		if (event.phase === "registered") {
			if (job || mirror) throw new Error("Duplicate workspace job registration");
			const gate = Promise.withResolvers<Terminal>();
			let report: Mirror["report"] | undefined;
			const id = manager.register("bash", event.label, async context => {
				report = context.reportProgress;
				const abort = () => {
					const current = this.#active.get(context.jobId);
					if (current && !this.#retiring) void this.#cancel(current).catch(() => {});
				};
				context.signal.addEventListener("abort", abort, { once: true });
				try {
					const terminal = await gate.promise;
					if (terminal.status === "failed") throw new Error(terminal.text);
					if (terminal.status === "cancelled" && !context.signal.aborted) {
						manager.cancel(context.jobId, { ownerId: identity.ownerId });
					}
					return terminal.text;
				} finally {
					context.signal.removeEventListener("abort", abort);
					const current = this.#active.get(context.jobId);
					try { await current?.cancellation; }
					finally { this.#active.delete(context.jobId); }
				}
			}, { id: event.id, ownerId: identity.ownerId, foreground: event.foreground });
			if (id !== event.id || !report) throw new Error("Native workspace mirror registration failed");
			job = manager.getJob(id)!;
			mirror = { id, job, gate, report, terminal: false, service: event.service };
			this.#active.set(id, mirror);
			this.#mirrors.set(job, mirror);
		}
		if (!job || !mirror || job.ownerId !== identity.ownerId) {
			throw new Error("Workspace event has no owned native job");
		}
		if (event.service) mirror.service = event.service;
		if (!event.foreground) manager.backgroundJob(event.id);

		const details: AsyncJobDetails = {
			...event.details,
			...(event.nativeResult ? {
				workspaceBashResult: event.nativeResult,
				...(event.nativeResult.exitCode === undefined ? {} : { exitCode: event.nativeResult.exitCode }),
			} : {}),
			...(event.service ? {
				service: event.service,
				...(event.service.exitCode === undefined ? {} : { exitCode: event.service.exitCode }),
			} : {}),
		};
		void mirror.report(event.text, details);

		if (event.phase === "release") manager.releaseForegroundJob(event.id);
		if (event.phase === "terminal") {
			if (mirror.terminal || event.status === "running") throw new Error("Invalid workspace terminal transition");
			mirror.terminal = true;
			if (event.status === "cancelled") manager.cancel(event.id, { ownerId: identity.ownerId });
			mirror.gate.resolve({ status: event.status, text: event.text });
		}
		for (const listener of this.#listeners) listener(event);
	}

	async retire(): Promise<void> {
		this.#retiring = true;
		const mirrors = [...this.#active.values()];
		this.fail(new DOMException('Native workspace journal retired', 'AbortError'));
		for (const mirror of mirrors) this.#manager?.cancel(mirror.id, { ownerId: this.#identity!.ownerId });
		await Promise.allSettled(mirrors.map(mirror => mirror.job.promise));
		this.#listeners.clear();
	}

	fail(error: Error): void {
		if (this.#failure) return;
		this.#failure = error;
		for (const mirror of this.#active.values()) mirror.gate.reject(error);
	}

	ownedRemote(id: string): Mirror | undefined {
		this.assertCurrent();
		const manager = this.#manager!;
		const owner = this.#identity!.ownerId;
		const direct = manager.getJob(id);
		if (direct?.ownerId === owner) {
			const mirror = this.#mirrors.get(direct);
			if (mirror) return mirror;
		}
		const matching = manager.getAllJobs({ ownerId: owner })
			.map(job => this.#mirrors.get(job))
			.filter((value): value is Mirror => value?.service?.name === id);
		if (matching.length > 1) {
			const live = matching.filter(value => value.job.status === "running");
			if (live.length === 1) return live[0];
			throw new Error("Service name has multiple retained generations; use its workspace job ID");
		}
		return matching[0];
	}

	remoteRequest(uri: AtomicWorkspaceUri, operation: "read" | "write", content?: string): WorkspaceProtocolRequest {
		const [id, ...tail] = uri.body.split("/");
		const mirror = this.ownedRemote(id);
		if (!mirror) throw new Error("Contained process not owned by this caller");
		return {
			operation,
			path: `proc://${mirror.service?.name ?? mirror.id}${tail.length ? `/${tail.join("/")}` : ""}${uri.selector}`,
			content,
			serviceId: mirror.service?.id,
		};
	}

	async cancel(id: string): Promise<AgentToolResult> {
		const mirror = this.ownedRemote(id);
		if (!mirror) throw new Error("Contained process not owned by this caller");
		if (!this.#active.has(mirror.id)) {
			return this.#transport!.protocol({
				operation: "write",
				path: `proc://${mirror.service?.name ?? mirror.id}/kill`,
				serviceId: mirror.service?.id,
			});
		}
		this.#manager!.cancel(mirror.id, { ownerId: this.#identity!.ownerId });
		return this.#cancel(mirror);
	}

	#cancel(mirror: Mirror): Promise<AgentToolResult> {
		return mirror.cancellation ??= this.#transport!.cancelAndReap({
			operation: "write",
			path: `proc://${mirror.service?.name ?? mirror.id}/kill`,
			serviceId: mirror.service?.id,
		});
	}

	/** One call-local native router; no ctx.invokeTool/native-host fallback. */
	async protocol(
		operation: "read" | "write" | "edit",
		toolCallId: string,
		params: Record<string, unknown>,
		signal?: AbortSignal,
		update?: AgentToolUpdateCallback,
		callContext?: ExtensionContext,
	): Promise<AgentToolResult | undefined> {
		this.assertCurrent();
		const original = this.#session!;
		const planning = original.getPlanModeState?.()?.enabled === true;
		let raw: string;
		if (operation === "edit") {
			if (!planning) return undefined;
			if (typeof params.input !== "string") throw new Error("Plan edits require the native hashline payload");
			const serialized = JSON.stringify(params);
			if (Buffer.byteLength(serialized) > 4 * 1024 * 1024) throw new Error("Plan edit exceeds its byte bound");
			const inspection = editInspect("hashline", serialized);
			if (!inspection.paths.length || inspection.fileOps.length) throw new Error("Plan edits cannot rename or delete files");
			for (const target of inspection.paths) {
				const candidate = parseAtomicWorkspaceUri(unwrapHashlineHeaderPath(target));
				if (candidate.scheme !== "local" || !candidate.body || candidate.selector) {
					throw new Error("Plan edits may address only whole caller-scoped local:// artifacts");
				}
			}
			raw = unwrapHashlineHeaderPath(inspection.paths[0]!);
		} else {
			if (typeof params.path !== "string") return undefined;
			raw = params.path;
			if (!raw.includes("://")) {
				if (planning && operation === "write") throw new Error("Plan mode keeps the working tree read-only; use local:// for the plan");
				return undefined;
			}
		}
		const uri = parseAtomicWorkspaceUri(raw);
		const propose = uri.scheme === "xd" && uri.body === "propose" && !uri.selector;
		if (uri.scheme === "xd" && !propose) throw new Error("Only the native plan proposal device is admitted by this host");
		if (propose && !planning) throw new Error("Native plan proposal requires the live caller's active plan mode");
		if (planning && operation === "write") {
			if (!propose && uri.scheme !== "local") throw new Error("Plan mode keeps non-local namespaces read-only");
			if (params.content !== undefined && typeof params.content !== "string") throw new Error("Plan write content must be text");
			if (typeof params.content === "string" && Buffer.byteLength(params.content) > 4 * 1024 * 1024) throw new Error("Plan write exceeds its byte bound");
		}
		const allowed = new Set(["agent", "local", "artifact", "skill", "rule", "workspace", "memory", "cfg", "proc"]);
		if (!propose && !allowed.has(uri.scheme)) return undefined;
		if (operation !== "read" && uri.selector) throw new Error("Write URI cannot contain a read selector");
		if (operation === "write" && !propose && !["agent", "local", "proc"].includes(uri.scheme)) {
			throw new Error(`${uri.scheme}:// is read-only in the host capability`);
		}
		if (propose && operation === "read") return { content: [{ type: "text", text: resolutionDeviceUsage("propose") }] };
		if (uri.scheme === 'workspace') {
			if (!this.#grant!.readWorkspaceSource || !callContext) throw new Error('A bound read-only workspace source is required');
			return this.#grant!.readWorkspaceSource(toolCallId, params, signal, update, callContext);
		}

		if (uri.scheme === "artifact" && /^\d{40,}$/.test(uri.body)) {
			if (!uri.body.startsWith(this.artifactPrefix)) throw new Error("Artifact belongs to another workspace scope");
			if (operation !== "read") throw new Error("Workspace artifacts are read-only");
			return this.#transport!.protocol({ operation, path: raw }, signal, update);
		}
		if (uri.scheme === "proc" && uri.body) {
			if (operation === "edit") throw new Error("Process control cannot be edited");
			const [id, action, extra] = uri.body.split("/");
			if (extra && action !== "streams") throw new Error("Invalid process control URI");
			const remote = this.ownedRemote(id);
			if (remote) {
				if (operation === "write" && action === "mode" && params.content !== "session") {
					throw new Error("Contained services cannot persist or detach");
				}
				if (operation === "write" && action === "kill") return this.cancel(id);
				return this.#transport!.protocol(
					this.remoteRequest(uri, operation, typeof params.content === "string" ? params.content : undefined),
					signal,
					update,
				);
			}
			if (id.startsWith("ws_")) throw new Error("Unknown or foreign workspace process");
			const task = this.#manager!.getJob(id);
			if (!task || task.type !== "task" || task.ownerId !== this.#identity!.ownerId) {
				throw new Error("Native task not owned by this caller");
			}
		}

		const grant = this.#grant!;
		const registry = new AgentRegistry();
		const visible = new Set([this.#identity!.ownerId]);
		const refs = original.agentRegistry?.list() ?? [];
		for (let changed = true; changed;) {
			changed = false;
			for (const ref of refs) {
				if (ref.parentId && visible.has(ref.parentId) && !visible.has(ref.id)) {
					visible.add(ref.id);
					changed = true;
				}
			}
		}
		for (const ref of refs) {
			if (!visible.has(ref.id) || ref.kind === "advisor") continue;
			if (ref.sessionFile) await requireContained(grant.privateRoot, ref.sessionFile);
			registry.register({ ...ref });
		}

		if (uri.scheme === "agent" && (!uri.body || uri.body === "all" || !visible.has(uri.body.split("/")[0]))) {
			throw new Error("Agent URI is outside the caller's admitted descendant tree");
		}

		const skills = (grant.resolveSource ? [] : original.skills ?? []).map(skill => ({ ...skill, containRoot: grant.privateRoot }));
		for (const skill of skills) {
			await requireContained(grant.privateRoot, skill.baseDir);
			await requireContained(grant.privateRoot, skill.filePath);
		}
		const rules = [...(grant.resolveSource ? [] : original.activeRules ?? [])];
		for (const rule of rules) if (rule.path) await requireContained(grant.privateRoot, rule.path);
		if (uri.scheme === "skill" && !grant.resolveSource) {
			const named = uri.body.split("/");
			const exists = skills.some(skill => skill.name === named[0] || skill.name === named.slice(0, 2).join("/"));
			if (!exists) throw new Error("Unknown caller-scoped skill");
		}
		if (uri.scheme === "rule" && !grant.resolveSource && !rules.some(rule => rule.name === uri.body)) {
			throw new Error("Unknown caller-scoped rule");
		}
		if (uri.scheme === "memory" && uri.body.split("/")[0] !== "root") {
			throw new Error("Only the caller's private local-memory namespace is admitted");
		}

		const nativeSession: ToolSession = {
			...original,
			editStore: getEditStore(original),
			// This view really implements the bounded native plan editor below.
			// A root's builtin/extension display hint is not its capability set.
			hasEditTool: planning || original.hasEditTool,
			settings: workspaceSettings(this.ceilings, false),
			settingsApproval: false,
			enableMCP: false,
			agentRegistry: registry,
			skills,
			activeRules: rules,
			localProtocolOptions: {
				getArtifactsDir: () => grant.localArtifactsDirectory,
				getSessionId: () => this.#identity!.sessionId,
			},
		};
		const router = new InternalUrlRouter();
		for (const scheme of [...router.specs().keys()]) {
			if (!allowed.has(scheme)) router.unregister(scheme);
		}
		for (const scheme of allowed) {
			if (scheme === 'workspace') continue;
			if (grant.resolveSource && (scheme === 'skill' || scheme === 'rule')) {
				router.register({ scheme, spec: { backing: 'remote', selectors: 'lines', immutable: true },
					resolve: async (url, context) => {
						this.assertCurrent();
						const value = await grant.resolveSource!(url.href, context?.signal);
						this.assertCurrent(); return value;
					}, locate: async () => null, locateSync: () => undefined });
				continue;
			}
			const handler = router.getHandler(scheme);
			if (!handler) throw new Error(`Native protocol handler missing: ${scheme}`);
			const readContext = (context?: ResolveContext): ResolveContext => ({
				...context,
				session: nativeSession,
				settings: nativeSession.settings,
				agentRegistry: registry,
				skills,
				rules,
				artifactDirectories: grant.artifactDirectories,
				memoryRoot: grant.memoryRoot,
				localProtocolOptions: nativeSession.localProtocolOptions,
			});
			const writeContext = (context?: WriteContext): WriteContext => ({
				...context,
				session: nativeSession,
				localProtocolOptions: nativeSession.localProtocolOptions,
			});
			const wrapped: ProtocolHandler = {
				scheme,
				spec: handler.spec,
				resolve: async (url, context) => {
					// Validate both possible agent-output files before native JSON
					// extraction, which intentionally has no locate() result.
					if (scheme === "agent") {
						for (const directory of grant.artifactDirectories) {
							for (const suffix of [".md", ".json"]) {
								const candidate = join(directory, `${url.rawHost}${suffix}`);
								try { await requireContained(grant.privateRoot, candidate); }
								catch (error) {
									if (!(error && typeof error === "object" && "code" in error && error.code === "ENOENT")) throw error;
								}
							}
						}
					}
					const result = await handler.resolve(url, readContext(context));
					if (result.sourcePath) await requireContained(grant.privateRoot, result.sourcePath);
					return result;
				},
			};
			if (handler.locate) wrapped.locate = async (url, context, options) => {
				const location = await handler.locate!(url, readContext(context), options);
				if (location) await requireContained(grant.privateRoot, location, options?.create === true);
				return location;
			};
			if (handler.locateSync) wrapped.locateSync = (url, context) =>
				handler.locateSync!(url, readContext(context));
			if (handler.write) wrapped.write = (url, content, context) =>
				handler.write!(url, content, writeContext(context));
			router.register(wrapped);
		}
		return withInternalUrlRouter(router, async () => {
			this.assertCurrent(); signal?.throwIfAborted();
			let result: AgentToolResult;
			if (propose) {
				const dispatched = await dispatchResolutionDevice(nativeSession, "propose", typeof params.content === "string" ? params.content : "");
				result = { ...dispatched.result, details: { xdev: dispatched.xdev } };
			} else {
				const tool = operation === "edit" ? new EditTool(nativeSession, "hashline") : operation === "read" ? new ReadTool(nativeSession) : new WriteTool(nativeSession);
				result = await tool.execute(toolCallId, params as never, signal, update);
			}
			this.assertCurrent(); signal?.throwIfAborted();
			return result;
		});
	}
}
