import { randomUUID } from "node:crypto";
import type { Api, Model } from "@oh-my-pi/pi-ai";
import {
  getNativeInferenceContext,
  type BindInferenceOwner,
  type NativeInferenceIdentity,
  type NativeInferencePurpose,
} from "@oh-my-pi/pi-ai/utils/inference-context";
import type {
  AgentRef,
  AgentRegistry,
} from "@oh-my-pi/pi-coding-agent";
import type { ModelAttemptAttribution } from "./model-ledger";

export interface ModelGenerationAdmission {
  /** Native registry handle. Kept private; never persisted as usage metadata. */
  readonly agentId: string;
  /** Includes parked generations, but excludes replaced/revoked generations. */
  readonly isCurrent: (generation: object) => boolean;
  /** True only while this generation has an admitted live native session. */
  readonly canDispatch: (generation: object) => boolean;
}

export interface ResearchModelBinding {
  readonly runId: string;
  readonly runGeneration: number;
}

export interface RootModelSessionInput extends ModelGenerationAdmission {
  readonly chatId: string;
  readonly currentChatId?: () => string;
  readonly model?: Model<Api>;
  /**
   * Undefined permits login/setup UI, but admits no inference.
   * Only the operator-side login/account selection may authorize it later.
   */
  readonly accountId?: string;
  readonly research?: ResearchModelBinding;
}

export interface ModelSessionLease {
  readonly agentId: string;
  /** Opaque, host-issued identity persisted in the existing usage authority. */
  readonly ownerId: string;
  readonly parentGeneration: object | undefined;
  readonly bind: BindInferenceOwner;
  /** Host admission of an already validated restored registry generation. */
  admitGeneration(generation: object): void;
  /** Retire authorization; do not call merely because a child is parked. */
  close(): void;
}

export interface RootModelSessionLease extends ModelSessionLease {
  authorizeModel(model: Model<Api>): void;
  authorizeAccount(accountId: string | undefined): void;
  invalidate(): void;
}

export interface TrustedModelStamp {
  readonly purpose: NativeInferencePurpose;
  readonly attribution: Readonly<ModelAttemptAttribution>;
}

interface ModelPin {
  readonly provider: "openai-codex" | "anthropic";
  readonly api: "openai-codex-responses" | "anthropic-messages";
  readonly id: string;
  readonly wireModelId: string;
}

interface RootPermission {
  readonly chatId: string;
  readonly currentChatId?: () => string;
  readonly research?: ResearchModelBinding;
  model: ModelPin | undefined;
  accountId: string | undefined;
  revision: number;
}

interface LeaseState extends ModelGenerationAdmission {
  readonly ownerId: string;
  readonly root: RootPermission;
  readonly parent?: LeaseState;
  readonly owners: Map<string, object>;
  generation?: object;
  lastSessionId?: string;
  closed: boolean;
  publicLease?: ModelSessionLease;
}

interface OwnerRecord {
  readonly state: LeaseState;
  readonly sessionId: string;
  readonly parentSessionId: string | undefined;
  readonly revision: number;
}

interface StampProof {
  readonly record: OwnerRecord;
  readonly revision: number;
}

const uuidPattern =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const nativeAgentPattern =
  /^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/;
const modelPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const safeIdPattern = /^[A-Za-z0-9_-]{1,128}$/;

function pinModel(model: Model<Api>): ModelPin {
  const wireModelId = model.requestModelId ?? model.id;
  const okCodex = model.provider === "openai-codex" && model.api === "openai-codex-responses";
  const okAnthropic = model.provider === "anthropic" && model.api === "anthropic-messages";
  if (
    (!okCodex && !okAnthropic) ||
    !modelPattern.test(model.id) ||
    !modelPattern.test(wireModelId)
  ) {
    throw new Error("Model is outside native authorization");
  }
  return Object.freeze({
    provider: model.provider as "openai-codex" | "anthropic",
    api: model.api as "openai-codex-responses" | "anthropic-messages",
    id: model.id,
    wireModelId,
  });
}

function checkAccountId(accountId: string): void {
  if (!/^[A-Za-z0-9_-]{1,256}$/.test(accountId)) {
    throw new Error("Invalid operator-selected Codex account");
  }
}

/** Host ownership registry, not a spending authority. */
export class ModelAttribution {
  private readonly generations = new WeakMap<object, LeaseState>();
  private readonly owners = new WeakMap<object, OwnerRecord>();
  private readonly stamps = new WeakMap<TrustedModelStamp, StampProof>();

  issueRoot(input: RootModelSessionInput): RootModelSessionLease {
    if (input.research && input.currentChatId) throw new Error('Research conversation binding is immutable');
    if (!safeIdPattern.test(input.chatId)) {
      throw new Error("Invalid host conversation identity");
    }
    if (input.research && !input.model) throw new Error("Research requires an explicitly admitted model");
    if (input.accountId !== undefined) checkAccountId(input.accountId);
    if (
      input.research &&
      (
        !/^run_[a-f0-9]{32}$/.test(input.research.runId) ||
        !Number.isSafeInteger(input.research.runGeneration) ||
        input.research.runGeneration < 1
      )
    ) {
      throw new Error("Invalid host research ownership");
    }

    const root: RootPermission = {
      chatId: input.chatId,
      currentChatId: input.currentChatId,
      model: input.model ? pinModel(input.model) : undefined,
      accountId: input.accountId,
      revision: 1,
      ...(input.research
        ? { research: Object.freeze({ ...input.research }) }
        : {}),
    };
    const state = this.createState(input, root);
    const base = this.expose(state);

    const lease: RootModelSessionLease = Object.freeze({
      ...base,
      invalidate: (): void => {
        if (state.closed || root.research) throw new Error('This conversation authorization is immutable or retired');
        root.revision++;
      },
      authorizeModel: (model: Model<Api>): void => {
        if (state.closed || root.research) {
          throw new Error("This model authorization is immutable or retired");
        }
        const next = pinModel(model);
        if (
          next.id !== root.model?.id ||
          next.wireModelId !== root.model?.wireModelId
        ) {
          root.model = next;
          root.revision++;
        }
      },
      authorizeAccount: (accountId: string | undefined): void => {
        if (state.closed || root.research) {
          throw new Error("This account authorization is immutable or retired");
        }
        if (accountId !== undefined) checkAccountId(accountId);
        if (root.accountId !== accountId) {
          root.accountId = accountId;
          root.revision++;
        }
      },
    });
    state.publicLease = lease;
    return lease;
  }

  issueChild(
    parentGeneration: object,
    input: ModelGenerationAdmission,
  ): ModelSessionLease {
    const parent = this.generations.get(parentGeneration);
    if (!parent) {
      throw new Error("Child has no admitted parent generation");
    }
    this.assertLineage(parent);
    const state = this.createState(input, parent.root, parent);
    return this.expose(state);
  }

  leaseForGeneration(generation: object): ModelSessionLease | undefined {
    const state = this.generations.get(generation);
    return state && !state.closed ? state.publicLease : undefined;
  }

  capture(): TrustedModelStamp {
    const context = getNativeInferenceContext();
    const record = context && this.owners.get(context.owner);
    if (!context || !record) {
      throw new Error("Inference has no admitted native session owner");
    }
    this.assertOwnerCurrent(record);

    const state = record.state;
    const attribution: ModelAttemptAttribution = Object.freeze({
      provider: state.root.model?.provider ?? "openai-codex",
      chatId: this.chatId(state.root),
      agentId: state.ownerId,
      sessionId: record.sessionId,
      ...(state.parent ? { parentAgentId: state.parent.ownerId } : {}),
      ...(record.parentSessionId
        ? { parentSessionId: record.parentSessionId }
        : {}),
      ...(state.root.research ? {
        runId: state.root.research.runId,
        runGeneration: state.root.research.runGeneration,
      } : {}),
      nativeInvocationId: context.invocationId,
      purposeSource: context.purpose === "unknown"
        ? "unknown"
        : "native-callsite",
      modelGrantRevision: state.root.revision,
    });

    const stamp: TrustedModelStamp = Object.freeze({
      purpose: context.purpose,
      attribution,
    });
    this.stamps.set(stamp, {
      record,
      revision: state.root.revision,
    });
    return stamp;
  }

  assertRequest(
    stamp: TrustedModelStamp,
    model: Model<Api>,
    payload: Record<string, unknown>,
    headers: Headers,
  ): void {
    const proof = this.proof(stamp);
    this.assertCurrent(stamp);
    const root = proof.record.state.root;
    const pin = root.model;
    if (!pin) throw new Error("No operator-admitted inference model is selected");
    if (
      model.provider !== pin.provider ||
      model.api !== pin.api ||
      model.id !== pin.id ||
      (model.requestModelId ?? model.id) !== pin.wireModelId ||
      payload.model !== pin.wireModelId
    ) {
      throw new Error("Inference attempted an unapproved model or wire model");
    }
    if (
      root.accountId === undefined ||
      headers.get("chatgpt-account-id") !== root.accountId
    ) {
      throw new Error("Inference attempted an unapproved Codex account");
    }
  }

  /** Recheck after asynchronous VM reservation and immediately before dispatch. */
  assertCurrent(stamp: TrustedModelStamp): void {
    const proof = this.proof(stamp);
    this.assertOwnerCurrent(proof.record);
    if (proof.record.state.root.revision !== proof.revision) {
      throw new Error("Inference authorization changed before dispatch");
    }
  }

  private createState(
    input: ModelGenerationAdmission,
    root: RootPermission,
    parent?: LeaseState,
  ): LeaseState {
    if (
      input.agentId.length > 128 ||
      !nativeAgentPattern.test(input.agentId)
    ) {
      throw new Error("Invalid native registry identity");
    }
    return {
      agentId: input.agentId,
      ownerId: randomUUID(),
      isCurrent: input.isCurrent,
      canDispatch: input.canDispatch,
      root,
      parent,
      owners: new Map(),
      closed: false,
    };
  }

  private expose(state: LeaseState): ModelSessionLease {
    const admitGeneration = (generation: object): void => {
      if (
        state.closed ||
        (state.generation !== undefined && state.generation !== generation) ||
        !state.isCurrent(generation)
      ) {
        throw new Error("Native session generation is not admitted");
      }
      const existing = this.generations.get(generation);
      if (existing && existing !== state && !existing.closed) {
        throw new Error("Native generation already has a different owner");
      }
      state.generation = generation;
      this.generations.set(generation, state);
      this.assertLineage(state);
    };

    const lease: ModelSessionLease = Object.freeze({
      agentId: state.agentId,
      ownerId: state.ownerId,
      parentGeneration: state.parent?.generation,
      admitGeneration,
      bind: (identity: NativeInferenceIdentity): object => {
        if (
          identity.agentId !== state.agentId ||
          !uuidPattern.test(identity.sessionId)
        ) {
          throw new Error("Native session identity differs from its admission");
        }
        admitGeneration(identity.generation);
        if (!state.parent && state.root.currentChatId && this.chatId(state.root) !== identity.sessionId) throw new Error('Root owner does not match the actual current native journal');
        if (state.lastSessionId !== identity.sessionId) state.owners.clear();
        state.lastSessionId = identity.sessionId;
        const existing = state.owners.get(identity.sessionId);
        const prior = existing && this.owners.get(existing);
        if (prior && prior.revision === state.root.revision && prior.parentSessionId === state.parent?.lastSessionId) return existing!;
        const owner = Object.freeze({});
        state.owners.set(identity.sessionId, owner);
        this.owners.set(owner, {
          state,
          sessionId: identity.sessionId,
          parentSessionId: state.parent?.lastSessionId,
          revision: state.root.revision,
        });
        return owner;
      },
      close: (): void => {
        state.closed = true;
        state.owners.clear();
      },
    });
    state.publicLease = lease;
    return lease;
  }

  private assertLineage(state: LeaseState): void {
    for (
      let current: LeaseState | undefined = state;
      current;
      current = current.parent
    ) {
      if (
        current.closed ||
        current.generation === undefined ||
        !current.isCurrent(current.generation)
      ) {
        throw new Error("Inference owner or ancestor was retired");
      }
    }
  }

  private assertDispatchable(state: LeaseState): void {
    this.assertLineage(state);
    if (!state.canDispatch(state.generation!)) {
      throw new Error("Inference owner has no admitted live native session");
    }
  }

  private assertOwnerCurrent(record: OwnerRecord): void {
    this.assertDispatchable(record.state);
    if (record.state.lastSessionId !== record.sessionId) {
      throw new Error("Native session journal is no longer current");
    }
    if (record.revision !== record.state.root.revision) throw new Error('Native owner authorization revision is stale');
    if (record.state.parent && record.parentSessionId !== record.state.parent.lastSessionId) throw new Error('Native parent journal is no longer current');
    let root = record.state;
    while (root.parent) root = root.parent;
    if (root.root.currentChatId && root.lastSessionId !== this.chatId(root.root)) throw new Error('Native conversation journal changed before owner rebinding');
  }

  private chatId(root: RootPermission): string {
    const value = root.currentChatId ? root.currentChatId() : root.chatId;
    if (!safeIdPattern.test(value)) throw new Error('Invalid actual native conversation identity');
    return value;
  }

  private proof(stamp: TrustedModelStamp): StampProof {
    const proof = this.stamps.get(stamp);
    if (!proof) throw new Error("Unrecognized inference attribution stamp");
    return proof;
  }
}

/**
 * Used only after the parent session policy has approved the restored chain
 * against its root/history/workspace/registry generation.
 *
 * Parked ancestors need no live worker and need not fabricate a session UUID.
 * Their genuine session UUID becomes known when the SDK binds them on revival.
 */
export function bindRestoredModelLineage(
  attribution: ModelAttribution,
  root: RootModelSessionLease,
  chain: readonly AgentRef[],
  registry: AgentRegistry,
  approved: (ref: AgentRef) => boolean,
): ModelSessionLease {
  if (
    chain.length === 0 ||
    chain[0].id !== root.agentId ||
    chain[0].kind !== "main"
  ) {
    throw new Error("Restored model lineage lacks its approved root");
  }

  let lease: ModelSessionLease = root;
  const seen = new Set<object>();
  for (let index = 0; index < chain.length; index++) {
    const ref = chain[index];
    if (
      seen.has(ref) ||
      registry.get(ref.id) !== ref ||
      !approved(ref) ||
      (index > 0 && ref.parentId !== chain[index - 1].id)
    ) {
      throw new Error("Restored model lineage is not host-approved");
    }
    seen.add(ref);
    if (index > 0) {
      const parent = chain[index - 1];
      const existing = attribution.leaseForGeneration(ref);
      if (existing) {
        if (existing.parentGeneration !== parent) {
          throw new Error("Restored model owner changed parent generation");
        }
        lease = existing;
      } else {
        lease = attribution.issueChild(parent, {
          agentId: ref.id,
          isCurrent: generation =>
            registry.get(ref.id) === generation && approved(ref),
          canDispatch: generation =>
            registry.get(ref.id) === generation &&
            ref.session !== null &&
            !ref.session.isDisposed,
        });
      }
    }
    lease.admitGeneration(ref);
  }
  return lease;
}
