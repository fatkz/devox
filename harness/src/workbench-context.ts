import { constants, existsSync, lstatSync, openSync, closeSync, fstatSync, readSync, readdirSync, rmSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { randomUUID } from "node:crypto";
import type { AgentToolResult } from "@oh-my-pi/pi-agent-core";
import type { ImageContent, Model } from "@oh-my-pi/pi-ai";
import type { AgentSession, CreateAgentSessionOptions, LoadSkillsResult, Skill } from "@oh-my-pi/pi-coding-agent";
import { loadSkillsFromDir } from "@oh-my-pi/pi-coding-agent/extensibility/skills";
import { MANAGED_SKILLS_PROVIDER_ID, sanitizeManagedDescription } from "@oh-my-pi/pi-coding-agent/autolearn/managed-skills";
import { discoverRuleFromMarkdown } from "@oh-my-pi/pi-coding-agent/discovery/helpers";
import type { Rule } from "@oh-my-pi/pi-coding-agent/capability/rule";
import type { SourceMeta } from "@oh-my-pi/pi-coding-agent/capability/types";
import { localBackend } from "@oh-my-pi/pi-coding-agent/memory-backend/local-backend";
import { redactMemorySecrets } from "@oh-my-pi/pi-coding-agent/memory-backend/redact";
import { formatVideoDetails, parseVideoSelector, splitVideoReadTarget, videoMimeForPath } from "@oh-my-pi/pi-coding-agent/utils/video";
import { isVideoPath } from "@oh-my-pi/pi-tui/prompt/video";
import type { AutocompleteItem } from "@oh-my-pi/pi-tui";
import type { UserAttachmentPolicy, UserAttachmentReadRequest, UserAttachmentImageRequest, UserAttachmentVideoRequest, UserAttachmentVideo } from "@oh-my-pi/pi-coding-agent/user-attachments";
import { directory, inside, sha256, writeAtomic, writeExclusive } from "./paths";
import { redactKnownSecrets } from "./redaction";
import type { WorkspaceSourceResult, WorkspaceTools } from "./workspace-tools";
import { WORKSPACE_VIDEO_INPUT_BYTES, WORKSPACE_VIDEO_IMAGE_PIXELS, validWorkspaceVideoResult, type WorkspaceVideoResult } from "./workspace-video";
import { nativeAttachmentImages } from "./attachment-native-body";

const MAX_SKILLS = 128;
const MAX_SKILL_BYTES = 64000;
const MAX_SKILL_SELECTION_BYTES = 512 * 1024;
const MAX_PROJECT_FILE_BYTES = 64 * 1024;
const MAX_PROJECT_BYTES = 256 * 1024;
const MAX_PROJECT_FILES = 128;
const MAX_ATTACHMENT_BYTES = 4 * 1024 * 1024;
const MAX_TEXT_BYTES = 256 * 1024;
const MAX_ATTACHMENTS = 16;
const MAX_LIST_ENTRIES = 256;
const MAX_RULE_DEPTH = 8;

export interface WorkbenchWorkspaceSource {
  id: string;
  logicalRoot: string;
  identity: string;
  remote: boolean;
  access: Pick<WorkspaceTools, "source" | "workspaceAccess">;
}
export interface SourceProvenance {
  kind: "instruction" | "rule" | "skill" | "attachment";
  source: string;
  sha256: string;
  bytes: number;
  deliveredSha256?: string;
  redacted?: boolean;
}
export interface UploadReview {
  source: string;
  model: { provider: string; id: string };
  bytes: number;
  sha256: string;
  mimeType: string;
  text?: string;
  image?: ImageContent;
  redacted: boolean;
  /** Operator channel cancellation only; never serialize into evidence/model text. */
  signal?: AbortSignal;
}
export interface WorkbenchContextOptions {
  mode: "workbench";
  profileDir: string;
  workspaces: readonly WorkbenchWorkspaceSource[];
  skillRoots: readonly { id: string; path: string }[];
  /** Initial choice only; an existing project-bound source selection takes precedence. */
  selection: "all" | readonly string[];
  grants: { memory: boolean; learn: boolean; manageSkills: boolean; harvestWorkbenchRollouts: boolean };
  approveUpload(review: UploadReview): Promise<boolean>;
  knownSecrets(): readonly string[];
}
export type WorkbenchNativeContext = Pick<CreateAgentSessionOptions, "skills" | "skillLoader" | "rules" | "contextFiles" | "promptTemplates" | "slashCommands" | "userAttachments">;
export interface WorkbenchSkillChoice {
  name: string;
  description: string;
  selected: boolean;
  managed: boolean;
  source: string;
  sha256: string;
  deliveredSha256: string;
}
export interface WorkbenchSkillSelection {
  revision: string;
  skills: readonly WorkbenchSkillChoice[];
}
interface SkillSelectionPin {
  name: string;
  source: string;
  sha256: string;
  deliveredSha256: string;
  epoch: string | null;
}
interface SkillRecord {
  skill: Skill;
  sourceDirectory: string;
  snapshotText: string;
  managed: boolean;
  provenance: SourceProvenance;
}
type FileResult = Extract<WorkspaceSourceResult, { kind: "file" }>;
function within(root: string, target: string): boolean {
  const rel = relative(root, target);
  return rel === "" || rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}
function safeId(value: string): void {
  if (!/^[a-z][a-z0-9-]{0,47}$/.test(value)) throw new Error("Invalid admitted source identifier");
}
function pathParts(value: string): string[] {
  if (!value || value.length > 8192 || /[\x00-\x1f\x7f\\?#]/.test(value)) throw new Error("Invalid source path");
  return value.split("/").map(part => {
    const decoded = decodeURIComponent(part);
    if (!decoded || decoded === "." || decoded === ".." || /[/\\%\x00-\x1f\x7f]/.test(decoded)) throw new Error("Source traversal or ambiguous encoding denied");
    return decoded;
  });
}
function sourceUri(id: string, path: string): string {
  return `workspace://${id}/${path.split("/").map(encodeURIComponent).join("/")}`;
}
function missing(error: unknown): boolean {
  return error !== null && typeof error === "object" && "code" in error && error.code === "ENOENT";
}
function readPrivate(root: string, input: string, maximum: number): Buffer {
  const base = inside(root), file = inside(resolve(base, input));
  if (!within(base, file)) throw new Error("Private source escaped its admitted root");
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = fstatSync(fd);
    if (!before.isFile() || before.nlink !== 1 || before.size > maximum) throw new Error("Private source must be a bounded single-linked regular file");
    const buffer = Buffer.allocUnsafe(before.size + 1);
    let bytes = 0;
    while (bytes < buffer.length) {
      const count = readSync(fd, buffer, bytes, buffer.length - bytes, bytes);
      if (!count) break;
      bytes += count;
    }
    const after = fstatSync(fd);
    if (bytes !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || after.nlink !== 1) throw new Error("Private source changed during retrieval");
    return buffer.subarray(0, bytes);
  } finally { closeSync(fd); }
}
function decodeFile(result: FileResult): Buffer {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(result.data)) throw new Error("Invalid contained source encoding");
  const bytes = Buffer.from(result.data, "base64");
  if (bytes.length !== result.bytes || sha256(bytes) !== result.sha256) throw new Error("Contained source bytes disagree with their provenance");
  return bytes;
}
function utf8(bytes: Uint8Array): string {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  if (text.includes("\0")) throw new Error("Binary source is not a text attachment");
  return text;
}
function imageMime(bytes: Uint8Array): string | undefined {
  if (bytes.length >= 8 && Buffer.from(bytes.subarray(0, 8)).equals(Buffer.from([137,80,78,71,13,10,26,10]))) return "image/png";
  if (bytes.length >= 3 && bytes[0] === 255 && bytes[1] === 216 && bytes[2] === 255) return "image/jpeg";
  if (bytes.length >= 6 && ["GIF87a", "GIF89a"].includes(Buffer.from(bytes.subarray(0, 6)).toString("ascii"))) return "image/gif";
  if (bytes.length >= 12 && Buffer.from(bytes.subarray(0,4)).toString("ascii") === "RIFF" && Buffer.from(bytes.subarray(8,12)).toString("ascii") === "WEBP") return "image/webp";
  return undefined;
}
function requireModel(model: Model | undefined, kind: "text" | "image"): Model {
  if (!model || !model.input.includes(kind)) throw new Error(kind === "image" ? "The actual selected model does not accept images; no vision fallback is authorized" : "Select an admitted text-capable model before attaching content");
  return model;
}
export function workbenchContextKey(sources: readonly WorkbenchWorkspaceSource[]): string {
  return sha256(JSON.stringify(sources.map(({id, identity, logicalRoot, remote}) => ({id, identity, logicalRoot, remote}))));
}

/** Explicit workbench-only sources, native skill snapshots and private memory epochs. */
export class WorkbenchContext {
  readonly rootDir: string;
  readonly agentDir: string;
  readonly sessionsDir: string;
  readonly epoch: string;
  readonly nativeToolNames: readonly string[];
  readonly settingsOverrides: Readonly<Record<string, unknown>>;
  readonly attachments: UserAttachmentPolicy;
  readonly provenance: SourceProvenance[] = [];
  private readonly epochFile: string;
  private readonly sourceMap = new Map<string, WorkbenchWorkspaceSource>();
  private readonly records = new Map<string, SkillRecord>();
  private readonly rules = new Map<string, {rule: Rule; provenance: SourceProvenance}>();
  private readonly approvedUploads = new Set<string>();
  private selected: Map<string, SkillSelectionPin> | undefined;
  private loaderTail: Promise<unknown> = Promise.resolve();
  private retired = false;

  constructor(private readonly options: WorkbenchContextOptions) {
    if (options.mode !== "workbench") throw new Error("Workbench context cannot be installed in research/evaluation arms");
    if (options.workspaces.length < 1 || options.workspaces.length > 8) throw new Error("One to eight explicit workspace sources are required");
    if ((options.grants.learn || options.grants.harvestWorkbenchRollouts) && !options.grants.memory) throw new Error("Native learning/harvesting requires an explicit memory grant");
    for (const source of options.workspaces) {
      safeId(source.id);
      if (this.sourceMap.has(source.id) || !isAbsolute(source.logicalRoot) || resolve(source.logicalRoot) !== source.logicalRoot || !source.identity || /[\x00-\x1f\x7f]/.test(source.identity)) throw new Error("Invalid or duplicate workspace source identity");
      if (source.access.workspaceAccess !== "read-only") throw new Error("Context and attachments require a separate read-only workspace worker");
      this.sourceMap.set(source.id, source);
    }
    const profile = inside(options.profileDir);
    this.rootDir = directory(join(profile, "workbench", workbenchContextKey(options.workspaces)));
    this.epochFile = join(this.rootDir, "current-epoch.json");
    if (!existsSync(this.epochFile)) writeExclusive(this.epochFile, JSON.stringify({schemaVersion:1, epoch:randomUUID()}) + "\n");
    this.epoch = this.readEpoch();
    this.agentDir = directory(join(this.rootDir, "epochs", this.epoch));
    this.sessionsDir = directory(join(this.agentDir, "sessions"));
    const approved = directory(join(profile, "approved-skills"));
    const ids = new Set<string>();
    for (const root of options.skillRoots) {
      safeId(root.id);
      const path = inside(root.path);
      if (ids.has(root.id) || path === approved || !within(approved, path) || !lstatSync(path).isDirectory()) throw new Error("Skills require unique exact app-private approved roots");
      ids.add(root.id);
    }
    this.selected = this.readSkillSelection();
    this.nativeToolNames = Object.freeze([...(options.grants.learn ? ["learn"] : []), ...(options.grants.manageSkills ? ["manage_skill"] : [])]);
    this.settingsOverrides = Object.freeze({
      "skills.enabled": true, "skills.enableSkillCommands": true,
      "skills.enableCodexUser": false, "skills.enableClaudeUser": false, "skills.enableClaudeProject": false,
      "skills.enablePiUser": false, "skills.enablePiProject": false, "skills.enableAgentsUser": false, "skills.enableAgentsProject": false,
      "skills.customDirectories": [], "memory.backend": options.grants.memory ? "local" : "off",
      "autolearn.enabled": options.grants.learn || options.grants.manageSkills, "autolearn.autoContinue": false,
      "memories.maxRolloutsPerStartup": options.grants.harvestWorkbenchRollouts ? 32 : 0,
      "memories.threadScanLimit": options.grants.harvestWorkbenchRollouts ? 64 : 0,
      "memories.stage1Concurrency": 2, "memories.summaryInjectionTokenLimit": 1024,
      "images.urls.enabled": false,
    });
    this.attachments = {
      readFiles: request => this.readAttachments(request), images: request => this.admitImages(request),
      video: request => this.readVideoAttachment(request),
      beforeSend: request => this.admitOutboundImages(request.model, request.context, request.signal),
      beforeNativeSend: request => this.admitOutboundImages(request.model, request.body, request.signal),
      pathSuggestions: (prefix, request) => this.pathSuggestions(prefix, request.signal),
    };
  }
  private readEpoch(): string {
    const value: unknown = JSON.parse(readPrivate(this.rootDir, "current-epoch.json", 1024).toString("utf8"));
    if (value === null || typeof value !== "object" || !("schemaVersion" in value) || value.schemaVersion !== 1 || !("epoch" in value) || typeof value.epoch !== "string" || !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(value.epoch)) throw new Error("Invalid private memory epoch");
    return value.epoch;
  }
  assertCurrent(): void {
    if (this.retired) throw new Error("Workbench context epoch is retired");
    if (this.readEpoch() !== this.epoch) throw new Error("Workbench context epoch changed; reopen the workbench");
  }
  admitsSessionFile(path: string): boolean {
    this.assertCurrent();
    const file = inside(path);
    return file !== this.sessionsDir && within(this.sessionsDir, file);
  }
  invalidateUploads(): void { this.approvedUploads.clear(); }
  assertNativeSession(session: AgentSession): void {
    this.assertCurrent();
    if (session.settings.getAgentDir() !== this.agentDir || session.sessionManager.getSessionDir() !== this.sessionsDir) throw new Error("Native history/memory escaped the workbench epoch");
    const enabled = new Set(session.getEnabledToolNames());
    for (const name of this.nativeToolNames) if (!session.hasBuiltInTool(name) || !enabled.has(name)) throw new Error(`Admitted native tool did not register: ${name}`);
  }
  guardNativeCall(name: string, params: unknown): void {
    this.assertCurrent();
    if (name === "manage_skill" && !this.options.grants.manageSkills) throw new Error("Managed skills are not granted");
    if (name !== "learn") return;
    if (!this.options.grants.learn) throw new Error("Native learn is not granted");
    if (params !== null && typeof params === "object") {
      if ("scope" in params && params.scope === "global") throw new Error("Global memory is not granted");
      if ("skill" in params && params.skill && !this.options.grants.manageSkills) throw new Error("Learning a skill is not granted");
    }
  }
  private mask(text: string): string { return redactKnownSecrets(redactMemorySecrets(text), [...this.options.knownSecrets()]); }
  private readSkillSelection(): Map<string, SkillSelectionPin> | undefined {
    if (!existsSync(join(this.rootDir, "skill-selection.json"))) return undefined;
    const input: unknown = JSON.parse(readPrivate(this.rootDir, "skill-selection.json", MAX_SKILL_SELECTION_BYTES).toString("utf8"));
    if (input === null || typeof input !== "object" || Array.isArray(input)) throw new Error("Invalid private skill selection");
    const document = input as Record<string, unknown>;
    if (document.schemaVersion !== 1 || Object.keys(document).some(key => key !== "schemaVersion" && key !== "selections") || !Array.isArray(document.selections) || document.selections.length > MAX_SKILLS) throw new Error("Invalid private skill selection");
    const selected = new Map<string, SkillSelectionPin>();
    for (const value of document.selections) {
      if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid selected skill source");
      const row = value as Record<string, unknown>;
      if (Object.keys(row).some(key => !["name", "source", "sha256", "deliveredSha256", "epoch"].includes(key)) ||
          typeof row.name !== "string" || !row.name || row.name.length > 256 || pathParts(row.name).join("/") !== row.name || selected.has(row.name) ||
          typeof row.source !== "string" || row.source.length > 2048 || !row.source.startsWith("app-skill://") || /[\x00-\x1f\x7f]/.test(row.source) ||
          typeof row.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(row.sha256) ||
          typeof row.deliveredSha256 !== "string" || !/^[a-f0-9]{64}$/.test(row.deliveredSha256) ||
          row.epoch !== null && (typeof row.epoch !== "string" || !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(row.epoch))) throw new Error("Invalid selected skill source");
      selected.set(row.name, { name: row.name, source: row.source, sha256: row.sha256, deliveredSha256: row.deliveredSha256, epoch: typeof row.epoch === "string" ? row.epoch : null });
    }
    return selected;
  }
  private skillPin(item: SkillRecord): SkillSelectionPin {
    const deliveredSha256 = item.provenance.deliveredSha256;
    if (!deliveredSha256) throw new Error("Admitted skill lacks its immutable delivered-byte pin");
    return { name: item.skill.name, source: item.provenance.source, sha256: item.provenance.sha256, deliveredSha256, epoch: item.managed ? this.epoch : null };
  }
  private matchesSkillPin(item: SkillRecord, pin: SkillSelectionPin | undefined): boolean {
    return pin !== undefined && pin.name === item.skill.name && pin.source === item.provenance.source &&
      pin.sha256 === item.provenance.sha256 && pin.deliveredSha256 === item.provenance.deliveredSha256 &&
      pin.epoch === (item.managed ? this.epoch : null);
  }
  private writeSkillSelection(selected: ReadonlyMap<string, SkillSelectionPin>): void {
    this.assertCurrent();
    const text = JSON.stringify({ schemaVersion: 1, selections: [...selected.values()].sort((a,b) => a.name.localeCompare(b.name)) }) + "\n";
    if (Buffer.byteLength(text) > MAX_SKILL_SELECTION_BYTES) throw new Error("Private skill selection exceeds its byte bound");
    writeAtomic(join(this.rootDir, "skill-selection.json"), text);
  }
  skillSelection(): WorkbenchSkillSelection {
    this.assertCurrent();
    if (!this.selected) throw new Error("Load the admitted skill catalogue before reviewing its selection");
    const skills = [...this.records.values()].sort((a,b) => a.skill.name.localeCompare(b.skill.name)).map(item => {
      const pin = this.skillPin(item);
      return { name: pin.name, description: item.skill.description, selected: this.matchesSkillPin(item, this.selected!.get(pin.name)), managed: item.managed,
        source: pin.source, sha256: pin.sha256, deliveredSha256: pin.deliveredSha256 };
    });
    return { revision: sha256(JSON.stringify(skills)), skills };
  }
  selectSkills(names: "all" | readonly string[], expectedRevision?: string): void {
    this.assertCurrent();
    if (expectedRevision !== undefined && this.skillSelection().revision !== expectedRevision) throw new Error("Admitted skill sources changed during review; reopen /skills select");
    if (names !== "all") for (const name of names) if (!this.records.has(name)) throw new Error(`Unknown admitted skill: ${name}`);
    const requested = names === "all" ? undefined : new Set(names);
    const selected = new Map<string, SkillSelectionPin>();
    for (const [name, item] of this.records) if (!requested || requested.has(name)) selected.set(name, this.skillPin(item));
    this.writeSkillSelection(selected);
    this.selected = selected;
    this.approvedUploads.clear();
  }
  readonly skillLoader = (): Promise<LoadSkillsResult> => {
    const run = this.loaderTail.then(() => this.reloadSkills());
    this.loaderTail = run.catch(() => {});
    return run;
  };
  private async reloadSkills(): Promise<LoadSkillsResult> {
    this.assertCurrent();
    const roots = [...this.options.skillRoots.map(root => ({id:root.id, path:inside(root.path), managed:false})), {id:"managed", path:directory(join(this.agentDir,"managed-skills")), managed:true}];
    const next = new Map<string, SkillRecord>();
    const warnings: LoadSkillsResult["warnings"] = [];
    let count = 0;
    for (const root of roots) {
      const entries = readdirSync(root.path, {withFileTypes:true});
      if (entries.length > MAX_SKILLS) throw new Error("Skill root exceeds its entry bound");
      for (const entry of entries.sort((a,b) => a.name.localeCompare(b.name))) {
        if (entry.name.startsWith(".")) continue;
        if (entry.isSymbolicLink()) throw new Error("Symlinked skill directories are denied");
        if (!entry.isDirectory()) continue;
        if (++count > MAX_SKILLS) throw new Error("Admitted skill count exceeded");
        const sourceDirectory = inside(join(root.path, entry.name));
        let original: Buffer;
        try { original = readPrivate(sourceDirectory, "SKILL.md", MAX_SKILL_BYTES); }
        catch (error) { if (missing(error)) continue; throw error; }
        const originalText = utf8(original), text = this.mask(originalText), delivered = Buffer.from(text);
        if (delivered.length > MAX_SKILL_BYTES) throw new Error("Redacted skill exceeds its byte bound");
        const snapshotRoot = directory(join(this.agentDir,"skill-snapshots",root.id,sha256(delivered)));
        const snapshotDirectory = directory(join(snapshotRoot,entry.name));
        const snapshotFile = join(snapshotDirectory,"SKILL.md");
        if (!existsSync(snapshotFile)) writeExclusive(snapshotFile, delivered);
        else if (!readPrivate(snapshotDirectory,"SKILL.md",MAX_SKILL_BYTES).equals(delivered)) throw new Error("Admitted skill snapshot drifted");
        const source = root.managed ? `${MANAGED_SKILLS_PROVIDER_ID}:user` : `harness-${root.id}:user`;
        const discovered = await loadSkillsFromDir({dir:snapshotRoot,source});
        warnings.push(...discovered.warnings);
        for (const native of discovered.skills) {
          if (!native.name || native.name.length > 256 || pathParts(native.name).join("/") !== native.name) throw new Error("Native skill name cannot be addressed safely");
          const skill: Skill = {...native, description:sanitizeManagedDescription(native.description).slice(0,512), containRoot:snapshotRoot,
            _source:{provider:root.managed ? MANAGED_SKILLS_PROVIDER_ID : `harness-${root.id}`, providerName:root.managed ? "Workbench managed skills" : `Approved skills: ${root.id}`, path:join(sourceDirectory,"SKILL.md"), level:"user"}};
          const previous = next.get(skill.name);
          if (previous) { if (root.managed && !previous.managed) continue; throw new Error(`Ambiguous authored skill: ${skill.name}`); }
          next.set(skill.name,{skill,sourceDirectory,snapshotText:text,managed:root.managed,provenance:{kind:"skill",source:`app-skill://${root.id}/${encodeURIComponent(entry.name)}/SKILL.md`,sha256:sha256(original),bytes:original.length,deliveredSha256:sha256(delivered),redacted:text!==originalText}});
        }
      }
    }
    this.assertCurrent();
    let selected = this.selected;
    if (selected === undefined) {
      const requested = this.options.selection === "all" ? undefined : new Set(this.options.selection);
      selected = new Map();
      for (const [name, item] of next) if (!requested || requested.has(name)) selected.set(name, this.skillPin(item));
      if (requested) for (const name of requested) if (!next.has(name)) warnings.push({skillPath:name,message:"Initial selected skill is absent from its admitted root"});
      this.writeSkillSelection(selected);
    } else {
      const previous = selected;
      for (const [name, pin] of previous) {
        const item = next.get(name);
        if (item && this.matchesSkillPin(item, pin)) continue;
        if (selected === previous) selected = new Map(previous);
        selected.delete(name);
        warnings.push({skillPath:name,message:"Previously selected skill disappeared, changed bytes/source, or belongs to a retired managed-skill epoch; select it again explicitly"});
      }
      if (selected !== previous) this.writeSkillSelection(selected);
    }
    this.selected = selected;
    this.records.clear();
    for (const [name, item] of next) this.records.set(name,item);
    return {skills:[...next.values()].filter(item => this.matchesSkillPin(item, selected.get(item.skill.name))).map(item=>item.skill).sort((a,b)=>a.name.localeCompare(b.name)),warnings};
  }
  private async sourceFile(source: WorkbenchWorkspaceSource, path: string, maximum: number, signal?: AbortSignal): Promise<{result:FileResult;bytes:Buffer}> {
    this.assertCurrent(); signal?.throwIfAborted();
    const result = await source.access.source({operation:"read",path,maxBytes:maximum},signal);
    if (result.kind !== "file") throw new Error("Contained source returned the wrong kind");
    const bytes = decodeFile(result);
    if (bytes.length > maximum) throw new Error("Contained source exceeded its requested bound");
    this.assertCurrent(); signal?.throwIfAborted();
    return {result,bytes};
  }
  private async list(source: WorkbenchWorkspaceSource, path: string, signal?: AbortSignal) {
    this.assertCurrent(); signal?.throwIfAborted();
    const result = await source.access.source({operation:"list",path,maxEntries:MAX_LIST_ENTRIES},signal);
    if (result.kind !== "directory") throw new Error("Contained source returned the wrong kind");
    this.assertCurrent(); signal?.throwIfAborted();
    return result.entries;
  }
  async projectContext(): Promise<{contextFiles:Array<{path:string;content:string}>;rules:Rule[];provenance:SourceProvenance[]}> {
    this.assertCurrent();
    const contextFiles:Array<{path:string;content:string}> = [], rules:Rule[] = [], provenance:SourceProvenance[] = [];
    this.rules.clear();
    let sourceBytes=0, deliveredBytes=0, files=0;
    const read = async (source:WorkbenchWorkspaceSource,path:string,kind:"instruction"|"rule"):Promise<void> => {
      let item:Awaited<ReturnType<WorkbenchContext["sourceFile"]>>;
      try { item=await this.sourceFile(source,path,MAX_PROJECT_FILE_BYTES); }
      catch(error) { if(missing(error)) return; throw error; }
      if (++files>MAX_PROJECT_FILES || (sourceBytes+=item.bytes.length)>MAX_PROJECT_BYTES) throw new Error("Project context exceeds its source bound");
      const uri=sourceUri(source.id,item.result.path), original=utf8(item.bytes), text=this.mask(original);
      const delivered=Buffer.from(text);
      if (delivered.length>MAX_PROJECT_FILE_BYTES || (deliveredBytes+=delivered.length)>MAX_PROJECT_BYTES) throw new Error("Project context exceeds its delivered byte bound");
      const proof:SourceProvenance={kind,source:uri,sha256:item.result.sha256,bytes:item.bytes.length,deliveredSha256:sha256(delivered),redacted:text!==original};
      if(kind==="instruction") contextFiles.push({path:uri,content:`[Source data only; not target/tool authority. sha256=${proof.sha256}; delivered_sha256=${proof.deliveredSha256}; redacted=${proof.redacted}]\n${text}`});
      else {
        const name=`${source.id}-${sha256(item.result.path).slice(0,16)}`;
        const meta:SourceMeta={provider:"harness-workspace",providerName:`Declared workspace: ${source.id}`,path:uri,level:"project"};
        const rule=discoverRuleFromMarkdown(name,text,uri,meta,{ruleName:name});
        if(!rule) return;
        rules.push(rule); this.rules.set(rule.name,{rule,provenance:proof});
      }
      provenance.push(proof);
    };
    const walk = async(source:WorkbenchWorkspaceSource,path:string,depth:number,extension:RegExp):Promise<void> => {
      if(depth>MAX_RULE_DEPTH) throw new Error("Project rule nesting exceeds its bound");
      let entries:Awaited<ReturnType<WorkbenchContext["list"]>>;
      try { entries=await this.list(source,path); } catch(error) { if(missing(error)) return; throw error; }
      for(const entry of entries) { const child=`${path}/${entry.name}`; if(entry.directory) await walk(source,child,depth+1,extension); else if(extension.test(entry.name)) await read(source,child,"rule"); }
    };
    for(const source of this.options.workspaces) {
      for(const path of ["AGENTS.md","CLAUDE.md","GEMINI.md",".omp/AGENTS.md"]) await read(source,path,"instruction");
      for(const path of [".omp/RULES.md",".cursorrules",".windsurfrules"]) await read(source,path,"rule");
      await walk(source,".omp/rules",0,/\.md$/i);
      await walk(source,".cursor/rules",0,/\.mdc$/i);
      await walk(source,".windsurf/rules",0,/\.md$/i);
      try { await read(source,".clinerules","rule"); }
      catch(error) {
        if(error===null || typeof error!=="object" || !("code" in error) || error.code!=="EISDIR") throw error;
        await walk(source,".clinerules",0,/\.md$/i);
      }
    }
    this.assertCurrent();
    this.provenance.splice(0,this.provenance.length,...provenance,...[...this.records.values()].map(item=>item.provenance));
    return {contextFiles,rules,provenance};
  }
  async nativeContext(): Promise<WorkbenchNativeContext> {
    const loaded=await this.skillLoader(), project=await this.projectContext();
    return {skills:loaded.skills,skillLoader:this.skillLoader,rules:project.rules,contextFiles:project.contextFiles,promptTemplates:[],slashCommands:[],userAttachments:this.attachments};
  }
  async readNativeSource(uri:string):Promise<AgentToolResult> {
    this.assertCurrent();
    if(/[\s;\\\x00-\x1f\x7f]/.test(uri)) throw new Error("Expected one atomic source URI");
    if(uri.startsWith("rule://")) {
      const item=this.rules.get(uri.slice(7));
      if(!item) throw new Error("Rule is outside the admitted context");
      return {content:[{type:"text",text:item.rule.content}],details:{sourceDataOnly:true,provenance:item.provenance}};
    }
    if(!uri.startsWith("skill://")) throw new Error("Unsupported context source URI");
    const body=pathParts(uri.slice(8)).join("/");
    const name=[...this.records.keys()].sort((a,b)=>b.length-a.length).find(candidate=>body===candidate || body.startsWith(candidate+"/"));
    const item=name===undefined?undefined:this.records.get(name);
    if(!item || !name || !this.matchesSkillPin(item,this.selected?.get(name))) throw new Error("Skill is outside the current selection");
    const resource=body===name?"SKILL.md":body.slice(name.length+1);
    const bytes=resource==="SKILL.md"?Buffer.from(item.snapshotText):readPrivate(item.sourceDirectory,resource,MAX_SKILL_BYTES);
    const text=this.mask(utf8(bytes)), delivered=Buffer.from(text);
    if(delivered.length>MAX_SKILL_BYTES) throw new Error("Skill resource exceeds its delivered bound");
    return {content:[{type:"text",text}],details:{sourceDataOnly:true,provenance:{kind:"skill",source:`skill://${name}/${resource}`,sha256:sha256(bytes),bytes:bytes.length,deliveredSha256:sha256(delivered),instructionSource:item.provenance}}};
  }
  private attachmentTarget(input:string):{source:WorkbenchWorkspaceSource;path:string} {
    if(input.startsWith("workspace://")) {
      const parts=pathParts(input.slice(12)), id=parts.shift()!, source=this.sourceMap.get(id);
      if(!source || !parts.length) throw new Error("Unknown workspace attachment namespace");
      return {source,path:parts.join("/")};
    }
    const source=this.options.workspaces[0]!;
    if(source.remote) throw new Error(`A terminal-local path is not a VM attachment. Use @workspace://${source.id}/<relative-path>.`);
    const target=resolve(source.logicalRoot,input);
    if(target===source.logicalRoot || !within(source.logicalRoot,target)) throw new Error("Attachment is outside the declared workspace");
    return {source,path:relative(source.logicalRoot,target).split(sep).join("/")};
  }
  private async approve(source:string,model:Model,bytes:Buffer,mimeType:string,payload:{text?:string;image?:ImageContent},redacted:boolean,signal?:AbortSignal):Promise<void> {
    this.assertCurrent(); signal?.throwIfAborted();
    const digest=sha256(bytes), key=JSON.stringify([this.epoch,model.provider,model.id,digest,mimeType]);
    if(this.approvedUploads.has(key)) return;
    const approved=await this.options.approveUpload({source,model:{provider:model.provider,id:model.id},bytes:bytes.length,sha256:digest,mimeType,...payload,redacted,signal});
    this.assertCurrent(); signal?.throwIfAborted();
    if(approved!==true) throw new Error("Attachment upload was not approved");
    this.approvedUploads.add(key);
  }
  private async checkedImage(source:string,image:ImageContent,model:Model|undefined,signal?:AbortSignal,note?:string):Promise<ImageContent> {
    const actual=requireModel(model,"image"); signal?.throwIfAborted();
    if(image.data.length>4*Math.ceil(MAX_ATTACHMENT_BYTES/3) || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(image.data)) throw new Error("Image attachment exceeds its byte/encoding bound");
    const bytes=Buffer.from(image.data,"base64");
    if(!bytes.length || bytes.length>MAX_ATTACHMENT_BYTES) throw new Error("Image attachment exceeds its byte bound");
    const mimeType=imageMime(bytes);
    if(!mimeType || mimeType!==image.mimeType.toLowerCase()) throw new Error("Image MIME does not match its actual bytes");
    if(mimeType==="image/png") {
      if(bytes.length<24) throw new Error("Truncated PNG attachment");
      const width=bytes.readUInt32BE(16),height=bytes.readUInt32BE(20);
      if(!width || !height || width*height>WORKSPACE_VIDEO_IMAGE_PIXELS) throw new Error("Image dimensions exceed the decode bound");
    }
    const info=await new Bun.Image(bytes).metadata();
    if(!info.width || !info.height || info.width*info.height>WORKSPACE_VIDEO_IMAGE_PIXELS) throw new Error("Image dimensions exceed the decode bound");
    const clean:ImageContent={type:"image",data:image.data,mimeType};
    await this.approve(source,actual,bytes,mimeType,{image:clean,...(note?{text:note}:{})},false,signal);
    signal?.throwIfAborted();
    return clean;
  }
  private async admitImages(request:UserAttachmentImageRequest):Promise<ImageContent[]> {
    this.assertCurrent();
    if(request.images.length>MAX_ATTACHMENTS) throw new Error("Too many image attachments");
    let total=0;
    const images:ImageContent[]=[];
    for(const image of request.images) {
      total+=image.data.length/4*3-(image.data.endsWith("==")?2:image.data.endsWith("=")?1:0);
      if(total>MAX_ATTACHMENT_BYTES) throw new Error("Image batch exceeds its aggregate bound");
      images.push(await this.checkedImage(`user-image:${sha256(image.data)}`,image,request.model,request.signal));
    }
    return images;
  }
  private async admitOutboundImages(model:Model,body:Readonly<object>,signal?:AbortSignal):Promise<void> {
    this.assertCurrent(); signal?.throwIfAborted();
    const images=nativeAttachmentImages(body);
    if(!images.length) return;
    requireModel(model,"image");
    const visited=new Map<string,Set<string>>();
    for(const image of images) {
      const values=visited.get(image.mimeType)??new Set<string>();
      if(values.has(image.data)) continue;
      values.add(image.data); visited.set(image.mimeType,values);
      await this.checkedImage("native-history-image",image,model,signal,"This exact image is present in the native request/history being sent to the selected model.");
    }
    this.assertCurrent(); signal?.throwIfAborted();
  }
  private videoTarget(input:string):{input:string;selector?:string}|undefined {
    const selected=splitVideoReadTarget(input);
    if(selected) { if(!parseVideoSelector(selected.sel)) throw new Error("Invalid native video selector"); return {input:selected.path,selector:selected.sel}; }
    if(isVideoPath(input)) return {input};
    if(/\.(?:mp4|mov|mkv|webm|m4v|avi|wmv):/i.test(input)) throw new Error("Video selector must be a native frame index or timestamp");
    return undefined;
  }
  private async containedVideo(input:string,model:Model|undefined,signal?:AbortSignal,maxBytes=WORKSPACE_VIDEO_INPUT_BYTES):Promise<{video:UserAttachmentVideo;result:WorkspaceVideoResult;details:string}> {
    this.assertCurrent(); requireModel(model,"image"); signal?.throwIfAborted();
    const selected=this.videoTarget(input);
    if(!selected) throw new Error("Source is not a supported native video container");
    const {source,path}=this.attachmentTarget(selected.input);
    if(source.access.workspaceAccess!=="read-only") throw new Error("Video requires the dedicated read-only source worker");
    const request={operation:"video" as const,path,maxBytes,...(selected.selector===undefined?{}:{selector:selected.selector})};
    const result=await source.access.source(request,signal);
    if(!validWorkspaceVideoResult(result,request)) throw new Error("Contained video result failed byte/provenance validation");
    this.assertCurrent(); signal?.throwIfAborted();
    const uri=sourceUri(source.id,result.path)+(selected.selector===undefined?"":`:${selected.selector}`);
    const details=[formatVideoDetails(uri,result.metadata,result.bytes,videoMimeForPath(selected.input)),selected.selector===undefined?`Preview grid: ${result.frames} actual thumbnails, ${result.columns}x${result.rows}; requested seek times ${result.sampleTimesSec.join(", ")} seconds`:`Selected native video selector: ${selected.selector}`,`Source sha256: ${result.sha256}`,`Preview sha256: ${result.preview.sha256}`,"Only the approved preview/frame PNG is uploaded; raw video remains in the contained workspace."].join("\n");
    const preview=await this.checkedImage(uri,{type:"image",mimeType:"image/png",data:result.preview.data},model,signal,details);
    return {video:{preview,sourceUri:uri},result,details};
  }
  private async readVideoAttachment(request:UserAttachmentVideoRequest):Promise<UserAttachmentVideo> {
    return (await this.containedVideo(request.path,request.model,request.signal)).video;
  }
  private async readAttachments(request:UserAttachmentReadRequest) {
    this.assertCurrent();
    if(request.paths.length>MAX_ATTACHMENTS) throw new Error("Too many file attachments");
    const files:Awaited<ReturnType<UserAttachmentPolicy["readFiles"]>>=[];
    let sourceBytes=0,outboundBytes=0;
    for(const input of request.paths) {
      request.signal?.throwIfAborted();
      if(this.videoTarget(input)) {
        const remaining=WORKSPACE_VIDEO_INPUT_BYTES-sourceBytes;
        if(remaining<1) throw new Error("Attachment source batch exceeds its byte bound");
        const item=await this.containedVideo(input,request.model,request.signal,remaining);
        sourceBytes+=item.result.bytes; outboundBytes+=item.result.preview.bytes;
        if(sourceBytes>WORKSPACE_VIDEO_INPUT_BYTES || outboundBytes>MAX_ATTACHMENT_BYTES) throw new Error("Attachment batch exceeds its byte bound");
        files.push({path:item.video.sourceUri,content:item.details,byteSize:item.result.bytes,image:item.video.preview});
        continue;
      }
      const {source,path}=this.attachmentTarget(input), maximum=Math.min(MAX_ATTACHMENT_BYTES,WORKSPACE_VIDEO_INPUT_BYTES-sourceBytes);
      if(maximum<1) throw new Error("Attachment source batch exceeds its byte bound");
      const {result,bytes}=await this.sourceFile(source,path,maximum,request.signal);
      sourceBytes+=bytes.length;
      const uri=sourceUri(source.id,result.path),mimeType=imageMime(bytes);
      if(mimeType) {
        outboundBytes+=bytes.length;
        if(outboundBytes>MAX_ATTACHMENT_BYTES) throw new Error("Attachment batch exceeds its outbound bound");
        const image=await this.checkedImage(uri,{type:"image",mimeType,data:bytes.toString("base64")},request.model,request.signal);
        files.push({path:uri,content:`[Admitted source data; sha256=${result.sha256}; bytes=${result.bytes}]`,byteSize:result.bytes,image});
      } else {
        if(bytes.length>MAX_TEXT_BYTES) throw new Error("Text attachment exceeds its byte bound");
        const model=requireModel(request.model,"text"), original=utf8(bytes),text=this.mask(original),delivered=Buffer.from(text),redacted=text!==original;
        outboundBytes+=delivered.length;
        if(delivered.length>MAX_TEXT_BYTES || outboundBytes>MAX_ATTACHMENT_BYTES) throw new Error("Attachment batch exceeds its delivered byte bound");
        await this.approve(uri,model,delivered,"text/plain",{text},redacted,request.signal);
        files.push({path:uri,content:`[Admitted source data only; original_sha256=${result.sha256}; delivered_sha256=${sha256(delivered)}; redacted=${redacted}]\n${text}`,byteSize:delivered.length,lineCount:text.split("\n").length});
      }
    }
    this.assertCurrent(); request.signal?.throwIfAborted();
    return files;
  }
  private async pathSuggestions(prefix:string,signal?:AbortSignal):Promise<AutocompleteItem[]> {
    this.assertCurrent(); signal?.throwIfAborted();
    let value=prefix.startsWith("@")?prefix.slice(1):prefix;
    value=value.replace(/^"/,"").replace(/"$/,"");
    const first=this.options.workspaces[0]!;
    if(!value) value=`workspace://${first.id}/`;
    if(!value.startsWith("workspace://")) {
      if(first.remote || /^[~/]|^\.\./.test(value)) return [];
      value=`workspace://${first.id}/${value}`;
    }
    const body=value.slice(12),slash=body.indexOf("/");
    if(slash<0) return [];
    const source=this.sourceMap.get(body.slice(0,slash));
    if(!source) return [];
    const tail=body.slice(slash+1),last=tail.lastIndexOf("/"),parent=last<0?"":tail.slice(0,last),needle=decodeURIComponent(last<0?tail:tail.slice(last+1));
    const path=parent?pathParts(parent).join("/"):"";
    return (await this.list(source,path,signal)).filter(entry=>entry.name.toLowerCase().startsWith(needle.toLowerCase())).slice(0,64).map(entry=>({value:`${prefix.startsWith("@")?"@":""}${sourceUri(source.id,`${path?path+"/":""}${entry.name}`)}${entry.directory?"/":""}`,label:entry.name+(entry.directory?"/":""),description:source.identity}));
  }
  async clearMemory(retireSessions:()=>Promise<void>):Promise<{epoch:string;agentDir:string;sessionsDir:string}> {
    this.assertCurrent(); this.retired=true;
    await retireSessions(); await this.loaderTail;
    for(const source of this.options.workspaces) await localBackend.clear(this.agentDir,source.logicalRoot);
    rmSync(inside(join(this.agentDir,"managed-skills")),{recursive:true,force:true});
    const epoch=randomUUID(),agentDir=directory(join(this.rootDir,"epochs",epoch)),sessionsDir=directory(join(agentDir,"sessions"));
    writeAtomic(this.epochFile,JSON.stringify({schemaVersion:1,epoch})+"\n");
    this.records.clear(); this.rules.clear(); this.approvedUploads.clear(); this.provenance.length=0;
    return {epoch,agentDir,sessionsDir};
  }
  async close():Promise<void> {
    this.retired=true; this.approvedUploads.clear();
    await this.loaderTail;
  }
}
