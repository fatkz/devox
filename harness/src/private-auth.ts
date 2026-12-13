import { Database } from "bun:sqlite";
import { closeSync, constants, existsSync, openSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  AuthStorage,
  SqliteAuthCredentialStore,
  type AuthApiKeyOptions,
  type OAuthLoginController,
  type ResolvedApiKey,
} from "@oh-my-pi/pi-ai";
import { AbortError, MissingApiKeyError, OAuthRefreshUnavailableError } from "@oh-my-pi/pi-ai/error";
import { OAUTH_REFRESH_SKEW_MS } from "@oh-my-pi/pi-ai/auth/refresh";
import {
  ModelRegistry,
  Settings,
} from "@oh-my-pi/pi-coding-agent";
import type { Api, Model } from "@oh-my-pi/pi-ai";
import type { ModelKind } from "@oh-my-pi/pi-catalog/types";
import type { ChatConfig } from "./chat-config";
import { privateChatProfile } from "./chat-store";
import { inside, newId, readProject, STATE } from "./paths";

let PROVIDER: string = "openai-codex";
let PROVIDER_API: string = "openai-codex-responses";
/** Select the provider/API the private auth boundary admits (Codex or Anthropic/Claude). */
function selectProvider(provider: string): void {
  PROVIDER = provider;
  PROVIDER_API = provider === "anthropic" ? "anthropic-messages" : "openai-codex-responses";
}

type Operation = "login" | "refresh" | "logout";
export type PrivateAuthFailure =
  | "busy"
  | "cancelled"
  | "closed"
  | "invalid-bootstrap"
  | "login-failed"
  | "login-required"
  | "refresh-failed"
  | "logout-failed"
  | "unsupported-credential"
  | "availability-failed"
  | "storage-failed"
  | "cleanup-failed";

export class PrivateAuthError extends Error {
  constructor(readonly code: PrivateAuthFailure) {
    super(`Private Codex authentication: ${code}`);
    this.name = "PrivateAuthError";
  }
}

export interface PrivateAuthStatus {
  schemaVersion: 1;
  provider: typeof PROVIDER;
  profileScope: "application-private";
  state: "signed-out" | "stored" | "expired" | "unsupported-credential";
  operation: Operation | "idle" | "external-operation";
  oauthCredentials: number;
  refreshDueCredentials: number;
  catalogEligibleModels: number;
  lastFailure: PrivateAuthFailure | null;
  verification: "local-storage-only";
  providerInferenceVerified: false;
  provenance: "native-sdk" | "engineering-owned-provider-fixture";
}

export interface PrivateProviderAuthOptions {
  /** Parent-owned native settings, already scoped to the private application. */
  settings?: Settings;
  /** Engineering source-code seam only; never a config or CLI option. */
  engineeringFixture?: true;
}

function acquireOperation(path: string): () => void {
  const identity = JSON.stringify({
    schemaVersion: 1,
    pid: process.pid,
    owner: newId("auth"),
  });
  let fd: number;
  try {
    fd = openSync(
      inside(path),
      constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
      0o600,
    );
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") throw new PrivateAuthError("busy");
    throw new PrivateAuthError("storage-failed");
  }
  try {
    writeFileSync(fd, identity);
  } catch {
    closeSync(fd);
    try { unlinkSync(inside(path)); } catch {}
    throw new PrivateAuthError("storage-failed");
  }
  closeSync(fd);
  return () => {
    try {
      if (readProject(path) !== identity) throw new PrivateAuthError("cleanup-failed");
      unlinkSync(inside(path));
    } catch {
      throw new PrivateAuthError("cleanup-failed");
    }
  };
}

function assertBootstrap(agentDir: string): void {
  if (
    process.env.PI_CODING_AGENT_DIR !== agentDir ||
    process.env.HOME !== join(STATE, "home") ||
    process.env.OMP_PROFILE !== undefined ||
    process.env.PI_PROFILE !== undefined ||
    process.env.OMP_AUTH_BROKER_URL !== undefined ||
    process.env.OMP_AUTH_BROKER_TOKEN !== undefined
  ) {
    throw new PrivateAuthError("invalid-bootstrap");
  }
}

export class PrivateProviderAuth {
  readonly #storage: AuthStorage;
  readonly #registry: ModelRegistry;
  readonly #paths: ReturnType<typeof privateChatProfile>;
  readonly #provenance: PrivateAuthStatus["provenance"];
  readonly #listeners = new Set<(status: PrivateAuthStatus) => void>();
  readonly #unsubscribe: (() => void)[] = [];
  #active?: { kind: Operation; abort: AbortController; done: Promise<void> };
  #lastFailure: PrivateAuthFailure | null = null;
  #epoch = 0;
  #revoking = false;
  #closing = false;
  #closePromise?: Promise<void>;

  constructor(
    storage: AuthStorage,
    paths: ReturnType<typeof privateChatProfile>,
    options: PrivateProviderAuthOptions,
  ) {
    this.#storage = storage;
    this.#paths = paths;
    this.#provenance = options.engineeringFixture
      ? "engineering-owned-provider-fixture"
      : "native-sdk";
    const owner = this;
    const settings = options.settings ?? Settings.isolated({ enabledProviders: [PROVIDER] });

    // This remains the genuine native registry. Only its private-auth boundary
    // is narrowed; wire serialization, refresh, affinity and retry stay native.
    this.#registry = new class extends ModelRegistry {
      override getAvailableForProviders(
        providers: ReadonlySet<string>,
        kind: ModelKind | "all" = "chat",
      ): Model<Api>[] {
        if (!providers.has(PROVIDER) || !owner.#canResolve()) return [];
        return super.getAvailableForProviders(new Set([PROVIDER]), kind)
          .filter(model => model.provider === PROVIDER && model.api === PROVIDER_API);
      }

      override hasConfiguredAuth(model: Model<Api>): boolean {
        return model.provider === PROVIDER &&
          model.api === PROVIDER_API &&
          owner.#canResolve() &&
          super.hasConfiguredAuth(model);
      }

      override hasConcreteAuth(provider: string): boolean {
        return provider === PROVIDER && owner.#canResolve() && super.hasConcreteAuth(provider);
      }

      override async getApiKey(
        model: Model<Api>,
        sessionId?: string,
        request?: { signal?: AbortSignal },
      ): Promise<string | undefined> {
        if (model.provider !== PROVIDER || model.api !== PROVIDER_API) return undefined;
        return (await this.getApiKeyWithCredentialForProvider(PROVIDER, sessionId, {
          baseUrl: model.baseUrl,
          modelId: model.id,
          signal: request?.signal,
        }))?.apiKey;
      }

      override async getApiKeyWithCredentialForProvider(
        provider: string,
        sessionId?: string,
        request?: AuthApiKeyOptions,
      ): Promise<ResolvedApiKey | undefined> {
        if (provider !== PROVIDER || !owner.#canResolve()) return undefined;
        const epoch = owner.#epoch;
        try {
          const resolved = await super.getApiKeyWithCredentialForProvider(provider, sessionId, request);
          if (epoch !== owner.#epoch || !owner.#canResolve() || !resolved) return undefined;
          // An env/runtime/config/static API key is never a subscription row.
          if (!owner.#storage.credentials.list(PROVIDER).some(row =>
            row.id === resolved.credentialId && row.credential.type === "oauth"
          )) return undefined;
          return resolved;
        } catch (error) {
          owner.#lastFailure = owner.#storage.credentials.hasOAuth(PROVIDER)
            ? "refresh-failed"
            : "login-required";
          owner.#emit();
          if (request?.signal?.aborted) throw new AbortError("Private Codex authentication cancelled");
          if (error instanceof OAuthRefreshUnavailableError) {
            throw new OAuthRefreshUnavailableError(PROVIDER, new Error("Private OAuth refresh unavailable"));
          }
          if (!owner.#storage.credentials.hasOAuth(PROVIDER)) {
            throw new MissingApiKeyError(PROVIDER, "Private Codex login is required");
          }
          throw new PrivateAuthError("refresh-failed");
        }
      }
    }(
      storage,
      join(paths.agentDir, "models.yml"),
      {
        ignoreLocalModelConfig: true,
        settings,
        cacheDbPath: join(paths.agentDir, "model-cache.sqlite"),
      },
    );

    this.#unsubscribe.push(
      storage.credentials.onGeneration(() => this.#emit()),
      storage.credentials.onDisabled(event => {
        if (event.provider !== PROVIDER) return;
        this.#lastFailure = "login-required";
        this.#emit();
      }),
    );
  }

  /** Host-only native dependencies. Never expose either object as tool output. */
  get storage(): AuthStorage { this.#assertOpen(); return this.#storage; }
  get registry(): ModelRegistry { this.#assertOpen(); return this.#registry; }

  #assertOpen(): void {
    if (this.#closing) throw new PrivateAuthError("closed");
  }

  #canResolve(): boolean {
    if (this.#closing || this.#revoking || this.#active?.kind === "logout") return false;
    const rows = this.#storage.credentials.list(PROVIDER);
    return rows.length > 0 &&
      rows.every(row => row.credential.type === "oauth") &&
      this.#storage.keys.source(PROVIDER, { env: "none" })?.kind === "oauth";
  }

  #snapshot(): PrivateAuthStatus {
    const rows = this.#storage.credentials.list(PROVIDER);
    const now = Date.now();
    const oauth = rows.filter(row => row.credential.type === "oauth");
    const due = oauth.filter(row =>
      row.credential.type === "oauth" &&
      row.credential.expires <= now + OAUTH_REFRESH_SKEW_MS
    ).length;
    const source = this.#storage.keys.source(PROVIDER, { env: "none" });
    const unsupported = rows.some(row => row.credential.type !== "oauth") ||
      source !== undefined && source.kind !== "oauth";
    return {
      schemaVersion: 1,
      provider: PROVIDER,
      profileScope: "application-private",
      state: unsupported ? "unsupported-credential" :
        oauth.length === 0 ? "signed-out" :
        oauth.every(row => row.credential.type === "oauth" && row.credential.expires <= now) ? "expired" : "stored",
      operation: this.#active?.kind ??
        (existsSync(this.#paths.authLock) ? "external-operation" : "idle"),
      oauthCredentials: oauth.length,
      refreshDueCredentials: due,
      catalogEligibleModels: this.#registry.getAvailableForProviders(new Set([PROVIDER])).length,
      lastFailure: this.#lastFailure,
      verification: "local-storage-only",
      providerInferenceVerified: false,
      provenance: this.#provenance,
    };
  }

  #emit(): void {
    if (this.#listeners.size === 0) return;
    const status = Object.freeze(this.#snapshot());
    for (const listener of this.#listeners) {
      // Observers receive only this allowlisted status, never native events.
      try { listener(status); } catch {}
    }
  }

  subscribe(listener: (status: PrivateAuthStatus) => void): () => void {
    this.#assertOpen();
    this.#listeners.add(listener);
    return () => { this.#listeners.delete(listener); };
  }

  /** Offline: no key resolution, usage probe, health probe or provider request. */
  async status(): Promise<PrivateAuthStatus> {
    this.#assertOpen();
    try {
      await this.#storage.credentials.reload();
      return this.#snapshot();
    } catch {
      throw new PrivateAuthError("storage-failed");
    }
  }

  cancel(): void {
    this.#active?.abort.abort(new PrivateAuthError("cancelled"));
  }

  async #mutate(
    kind: Operation,
    signal: AbortSignal | undefined,
    action: (signal: AbortSignal) => Promise<void>,
  ): Promise<PrivateAuthStatus> {
    this.#assertOpen();
    if (this.#active || this.#revoking && kind !== "logout") throw new PrivateAuthError("busy");
    const release = acquireOperation(this.#paths.authLock);
    const abort = new AbortController();
    const combined = signal ? AbortSignal.any([signal, abort.signal]) : abort.signal;
    const done = Promise.withResolvers<void>();
    this.#active = { kind, abort, done: done.promise };
    this.#emit();
    let failure: PrivateAuthError | undefined;
    try {
      if (combined.aborted) throw new PrivateAuthError("cancelled");
      await action(combined);
      this.#lastFailure = null;
    } catch (error) {
      failure = error instanceof PrivateAuthError ? error :
        new PrivateAuthError(combined.aborted ? "cancelled" :
          kind === "login" ? "login-failed" :
          kind === "logout" ? "logout-failed" :
          this.#storage.credentials.hasOAuth(PROVIDER) ? "refresh-failed" : "login-required");
      this.#lastFailure = failure.code;
    } finally {
      try {
        // Cancellation must not close SQLite before native rotation persistence.
        await this.#storage.waitForPendingOAuthRefreshes();
        await this.#storage.credentials.reload();
        await this.#registry.refreshProvider(PROVIDER, "offline");
      } catch {
        failure ??= new PrivateAuthError("availability-failed");
        this.#lastFailure = failure.code;
      }
      try { release(); }
      catch {
        failure = new PrivateAuthError("cleanup-failed");
        this.#lastFailure = failure.code;
      }
      this.#active = undefined;
      done.resolve();
      this.#emit();
    }
    if (failure) throw failure;
    return this.#snapshot();
  }

  /**
   * The controller is operator UI only. Native auth URLs/callback input must
   * never be copied into a model message, tool result or account evidence.
   */
  login(controller: OAuthLoginController): Promise<PrivateAuthStatus> {
    return this.#mutate("login", controller.signal, async signal => {
      // Actual native SQLite and native OAuth flow, but no persistent write
      // until the complete uncancelled result is accepted below.
      const stage = new AuthStorage(new SqliteAuthCredentialStore(new Database(":memory:")));
      try {
        const identity = await stage.oauth.login(PROVIDER, { ...controller, signal });
        if (signal.aborted) throw new PrivateAuthError("cancelled");
        const credential = stage.credentials.getOAuth(PROVIDER);
        if (!identity || identity.type !== "oauth" || !credential) {
          throw new PrivateAuthError("unsupported-credential");
        }
        await this.#storage.credentials.upsert(PROVIDER, credential);
        this.#epoch++;
      } finally {
        await stage.dispose();
      }
    });
  }

  /** Explicit control-plane action: refresh exact native OAuth rows, not a model call. */
  refresh(signal?: AbortSignal): Promise<PrivateAuthStatus> {
    return this.#mutate("refresh", signal, async activeSignal => {
      await this.#storage.credentials.reload();
      if (!this.#canResolve()) {
        throw new PrivateAuthError(
          this.#storage.credentials.has(PROVIDER) ? "unsupported-credential" : "login-required",
        );
      }
      const ids = this.#storage.oauth.accounts(PROVIDER).map(account => account.credentialId);
      for (const id of ids) {
        if (activeSignal.aborted) throw new PrivateAuthError("cancelled");
        // Native refresh includes durable leases, CAS, rotation and failure classification.
        await this.#storage.oauth.refresh(id, activeSignal);
      }
    });
  }

  /**
   * Parent must stop its active root/child/helper request producers before
   * invoking live-session logout. CLI logout should be used after leaving chat.
   * This removes local credentials; it does not claim upstream grant revocation.
   */
  async logout(): Promise<PrivateAuthStatus> {
    this.#assertOpen();
    if (this.#revoking) throw new PrivateAuthError("busy");
    this.#revoking = true;
    this.#epoch++;
    this.cancel();
    const active = this.#active?.done;
    try {
      await active;
      return await this.#mutate("logout", undefined, async () => {
        await this.#storage.waitForPendingOAuthRefreshes();
        await this.#storage.credentials.remove(PROVIDER);
        await this.#storage.credentials.reload();
        // Native delete can decline a write: confirm the actual durable result.
        if (this.#storage.credentials.has(PROVIDER)) throw new PrivateAuthError("logout-failed");
      });
    } finally {
      this.#revoking = false;
      this.#emit();
    }
  }

  close(): Promise<void> {
    if (!this.#closePromise) {
      this.#closing = true;
      this.#epoch++;
      this.cancel();
      this.#closePromise = (async () => {
        await this.#active?.done;
        for (const unsubscribe of this.#unsubscribe.splice(0)) unsubscribe();
        this.#listeners.clear();
        try { await this.#storage.dispose(); }
        catch { throw new PrivateAuthError("storage-failed"); }
      })();
    }
    return this.#closePromise;
  }
}

/** Import this module only after CLI isolateProcess() and private-profile bootstrap. */
export async function openPrivateProviderAuth(
  config: Pick<ChatConfig, "profileId" | "provider">,
  options: PrivateProviderAuthOptions = {},
): Promise<PrivateProviderAuth> {
  const paths = privateChatProfile(config);
  assertBootstrap(paths.agentDir);
  selectProvider(config.provider);
  let storage: AuthStorage | undefined;
  try {
    storage = await AuthStorage.create(paths.authFile);
    await storage.credentials.reload();
    return new PrivateProviderAuth(storage, paths, options);
  } catch {
    if (storage) await storage.dispose();
    throw new PrivateAuthError("storage-failed");
  }
}
