import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, rmSync } from "node:fs";
import { join } from "node:path";
import { initialChatConfig } from "../../src/chat-config";
import { privateChatProfile } from "../../src/chat-store";
import { directory, isolateProcess, newId, ROOT } from "../../src/paths";

isolateProcess();

const scenario = process.argv[2];
const cleanup: string[] = [];
const config = initialChatConfig(join(ROOT, "harness/workspaces", process.argv[4] ?? newId("authfixture")));
config.profileId = process.argv[3] ?? `auth-${newId("fixture").slice(8)}`;
const paths = privateChatProfile(config);
cleanup.push(config.workspace, paths.dir);
process.env.PI_CODING_AGENT_DIR = paths.agentDir;
process.chdir(directory(join(paths.agentDir, "bootstrap")));

const originalFetch = globalThis.fetch;
let tokenRequests = 0;
let rejectedEgress = 0;
let mode: "ok" | "transient" | "definitive" = "ok";
let hold: ReturnType<typeof Promise.withResolvers<void>> | undefined;
let started = Promise.withResolvers<void>();
let serial = 0;
const refreshTokens = new Set<string>();
const codes = new Map<string, { challenge: string; clientId: string; redirectUri: string }>();

const fixturePII = "engineering-auth@example.invalid";
const jwt = () => {
  const enc = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
  return `${enc({ alg: "none", typ: "JWT" })}.${enc({
    exp: Math.floor(Date.now() / 1000) + 3600,
    "https://api.openai.com/auth": {
      chatgpt_account_id: "engineering-private-account",
      chatgpt_plan_type: "engineering-fixture",
    },
    "https://api.openai.com/profile": { email: fixturePII },
    engineering_sequence: ++serial,
  })}.engineering-not-a-provider-signature`;
};

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  async fetch(request) {
    assert.equal(new URL(request.url).pathname, "/token");
    const form = new URLSearchParams(await request.text());
    const grant = form.get("grant_type");
    if (grant === "authorization_code") {
      const expected = codes.get(form.get("code") ?? "");
      assert(expected, "Owned authorization code was not issued");
      assert.equal(form.get("client_id"), expected.clientId);
      assert.equal(form.get("redirect_uri"), expected.redirectUri);
      const challenge = createHash("sha256")
        .update(form.get("code_verifier") ?? "")
        .digest("base64url");
      assert.equal(challenge, expected.challenge, "Native PKCE verifier did not match");
      codes.delete(form.get("code")!);
    } else {
      assert.equal(grant, "refresh_token");
      assert(refreshTokens.has(form.get("refresh_token") ?? ""), "Native rotation did not retain the current refresh token");
    }
    started.resolve();
    await hold?.promise;
    if (mode === "transient") {
      return Response.json({
        error: "temporarily_unavailable",
        error_description: `Engineering transient failure ${fixturePII}`,
      }, { status: 503 });
    }
    if (mode === "definitive") {
      return Response.json({
        error: "invalid_grant",
        error_description: `Engineering expired grant ${fixturePII}`,
      }, { status: 400 });
    }
    if (grant === "refresh_token") refreshTokens.delete(form.get("refresh_token")!);
    const refresh = `engineering-refresh-${serial + 1}`;
    const access = jwt();
    refreshTokens.add(refresh);
    return Response.json({ access_token: access, refresh_token: refresh, expires_in: 3600 });
  },
});

// Every external request is refused except the native OAuth token URL, which
// is transported to the owned HTTP fixture. No provider origin is contacted.
globalThis.fetch = async (input, init) => {
  const url = new URL(input instanceof Request ? input.url : String(input));
  if (url.href !== "https://auth.openai.com/oauth/token") {
    rejectedEgress++;
    throw new Error("Engineering fixture refused external egress");
  }
  tokenRequests++;
  return originalFetch(new URL("/token", server.url), init);
};

const {
  openPrivateProviderAuth,
  PrivateAuthError,
} = await import("../../src/private-auth");

const open = () => openPrivateProviderAuth(config, { engineeringFixture: true });
type Auth = Awaited<ReturnType<typeof open>>;
const services: Auth[] = [];
async function create() {
  const auth = await open();
  services.push(auth);
  return auth;
}
function controller(abort?: AbortController) {
  const issued = Promise.withResolvers<string>();
  return {
    signal: abort?.signal,
    onAuth(info: { url: string }) {
      const authorize = new URL(info.url);
      assert.equal(authorize.origin, "https://auth.openai.com");
      const code = newId("engineeringcode");
      codes.set(code, {
        challenge: authorize.searchParams.get("code_challenge")!,
        clientId: authorize.searchParams.get("client_id")!,
        redirectUri: authorize.searchParams.get("redirect_uri")!,
      });
      const callback = new URL(authorize.searchParams.get("redirect_uri")!);
      assert.equal(callback.protocol, "http:");
      assert(["localhost", "127.0.0.1", "[::1]"].includes(callback.hostname), "Native callback left loopback");
      callback.searchParams.set("state", authorize.searchParams.get("state")!);
      callback.searchParams.set("code", code);
      // Exercise native manual callback parsing without sending codes to an
      // unrelated process that might own the provider's fixed loopback port.
      issued.resolve(callback.href);
    },
    onPrompt: async () => issued.promise,
    onManualCodeInput: async (signal?: AbortSignal) => {
      signal?.throwIfAborted();
      const value = await issued.promise;
      signal?.throwIfAborted();
      return value;
    },
  };
}

async function login(auth: Auth) {
  await auth.login(controller());
}
function model(auth: Auth) {
  const selected = auth.registry.find("openai-codex", "gpt-6.1-sol");
  assert(selected, "Pinned native Codex catalog row is missing");
  return selected;
}
async function expire(auth: Auth) {
  const row = auth.storage.credentials.getOAuth("openai-codex");
  assert(row);
  await auth.storage.credentials.set("openai-codex", { ...row, expires: Date.now() - 120_000 });
}
function privateOutput(value: unknown) {
  const text = JSON.stringify(value);
  for (const forbidden of [
    fixturePII,
    "engineering-private-account",
    "engineering-refresh-",
    "engineering-not-a-provider-signature",
    "access_token",
    "refresh_token",
    "authorization_code",
  ]) assert(!text.includes(forbidden), "Public auth output contained private engineering material");
}

let result: Record<string, unknown>;
try {
  if (scenario === "empty") {
    const auth = await create();
    const status = await auth.status();
    privateOutput(status);
    result = {
      status,
      tokenRequests,
      rejectedEgress,
      spendingAccountCreated: existsSync(join(paths.dir, "account.sqlite")),
    };
  } else if (scenario === "login") {
    const auth = await create();
    const selected = model(auth);
    const before = auth.registry.getAvailableForProviders(new Set(["openai-codex"])).length;
    await login(auth);
    const status = await auth.status();
    const key = await auth.registry.getApiKey(selected, "engineering_session");
    assert(key && auth.storage.credentials.hasOAuth("openai-codex"));
    const selectedModelAvailable = auth.registry.getAvailableForProviders(new Set(["openai-codex"])).some(value => value.id === selected.id);
    const oldRows = auth.storage.credentials.list("openai-codex").map(row => row.id);
    await auth.close();
    const reopened = await create();
    const durable = await reopened.status();
    assert.deepEqual(reopened.storage.credentials.list("openai-codex").map(row => row.id), oldRows);
    assert.equal(await reopened.registry.getApiKey(model(reopened), "engineering_reopen"), key);
    privateOutput([status, durable]);
    result = {
      before,
      selectedModelAvailable,
      state: durable.state,
      durableCredential: true,
      nativeKeyResolved: true,
      tokenRequests,
      rejectedEgress,
      spendingAccountCreated: existsSync(join(paths.dir, "account.sqlite")),
    };
  } else if (scenario === "cancel") {
    const auth = await create();
    const abortBeforeCode = new AbortController();
    const cancelled = await auth.login({
      signal: abortBeforeCode.signal,
      onAuth() { abortBeforeCode.abort(); },
      onPrompt: async () => { throw new Error("Unexpected engineering prompt"); },
    }).then(() => false, error => error instanceof PrivateAuthError && error.code === "cancelled");
    assert(cancelled);
    assert.equal((await auth.status()).state, "signed-out");

    hold = Promise.withResolvers<void>();
    started = Promise.withResolvers<void>();
    const lateAbort = new AbortController();
    const pending = auth.login(controller(lateAbort));
    await started.promise;
    lateAbort.abort();
    hold.resolve();
    await pending.then(
      () => { throw new Error("Cancelled engineering exchange was accepted"); },
      error => assert(error instanceof PrivateAuthError && error.code === "cancelled"),
    );
    hold = undefined;
    assert.equal((await auth.status()).state, "signed-out");

    // A second native login proves cancellation left this private profile usable.
    await login(auth);
    result = {
      firstCancelled: cancelled,
      cancelledExchangeCommitted: false,
      nextLoginSucceeded: (await auth.status()).state === "stored",
      tokenRequests,
      rejectedEgress,
    };
  } else if (scenario === "refresh") {
    const auth = await create();
    const statuses: unknown[] = [];
    auth.subscribe(status => statuses.push(status));
    await login(auth);
    const selected = model(auth);
    await expire(auth);
    const expired = await auth.status();
    assert.equal(expired.state, "expired");

    mode = "transient";
    const transient = await auth.refresh().then(
      () => false,
      error => error instanceof PrivateAuthError && error.code === "refresh-failed",
    );
    assert(transient);
    assert(auth.storage.credentials.hasOAuth("openai-codex"));

    mode = "ok";
    await auth.refresh();
    const recovered = await auth.status();
    assert.equal(recovered.state, "stored");
    assert(await auth.registry.getApiKey(selected, "engineering_recovered"));

    mode = "definitive";
    await auth.refresh().then(
      () => { throw new Error("Definitively rejected engineering grant was accepted"); },
      error => assert(error instanceof PrivateAuthError && error.code === "login-required"),
    );
    const rejected = await auth.status();
    assert.equal(rejected.state, "signed-out");
    assert.equal(rejected.catalogEligibleModels, 0);
    assert((await auth.storage.credentials.listDisabled("openai-codex")).length > 0);
    privateOutput([statuses, expired, recovered, rejected]);
    result = {
      expiredState: expired.state,
      transientPreserved: transient,
      recoveredState: recovered.state,
      rejectedState: rejected.state,
      rejectedEligibleModels: rejected.catalogEligibleModels,
      statusesRedacted: true,
      tokenRequests,
      rejectedEgress,
    };
  } else if (scenario === "drain") {
    const auth = await create();
    await login(auth);
    await expire(auth);
    hold = Promise.withResolvers<void>();
    started = Promise.withResolvers<void>();
    const abort = new AbortController();
    const resolving = auth.registry.getApiKey(model(auth), "engineering_drain", { signal: abort.signal });
    void resolving.catch(() => {});
    await started.promise;
    abort.abort();
    const closing = auth.close();
    hold.resolve();
    await resolving.catch(() => {});
    await closing;
    hold = undefined;

    const reopened = await create();
    // The fixture accepts only the latest single-use refresh token.
    await reopened.refresh();
    result = {
      waitedForPersistence: true,
      nextNativeRefreshSucceeded: (await reopened.status()).state === "stored",
      tokenRequests,
      rejectedEgress,
    };
  } else if (scenario === "refresh-due") {
    const auth = await create();
    await login(auth);
    const { OAUTH_REFRESH_SKEW_MS } = await import("@oh-my-pi/pi-ai/auth/refresh");
    const credential = auth.storage.credentials.getOAuth("openai-codex");
    assert(credential);
    await auth.storage.credentials.set("openai-codex", { ...credential, expires: Date.now() + Math.max(2000, Math.floor(OAUTH_REFRESH_SKEW_MS / 2)) });
    result = { status: await auth.status(), tokenRequests, rejectedEgress };
  } else if (scenario === "logout") {
    const auth = await create();
    await login(auth);
    const selected = model(auth);
    assert(await auth.registry.getApiKey(selected, "engineering_before_logout"));

    // Even actual native runtime-key APIs cannot substitute a bearer for subscription auth.
    auth.storage.keys.setRuntime("openai-codex", "engineering-incompatible-api-key");
    assert.equal(await auth.registry.getApiKey(selected), undefined);
    assert.equal(auth.registry.getAvailableForProviders(new Set(["openai-codex"])).length, 0);
    auth.storage.keys.removeRuntime("openai-codex");

    await auth.logout();
    assert.equal(await auth.registry.getApiKey(selected), undefined);
    await auth.close();
    const reopened = await create();
    const status = await reopened.status();
    privateOutput(status);
    result = {
      state: status.state,
      catalogEligibleModels: status.catalogEligibleModels,
      activeRows: reopened.storage.credentials.list("openai-codex").length,
      apiKeySubstitutionDenied: true,
      tokenRequests,
      rejectedEgress,
      spendingAccountCreated: existsSync(join(paths.dir, "account.sqlite")),
    };
  } else if (scenario === "lock") {
    const first = await create();
    const second = await create();
    hold = Promise.withResolvers<void>();
    started = Promise.withResolvers<void>();
    const abort = new AbortController();
    const pending = first.login(controller(abort));
    await started.promise;
    const busy = await second.logout().then(
      () => false,
      error => error instanceof PrivateAuthError && error.code === "busy",
    );
    assert(busy);
    abort.abort();
    hold.resolve();
    await pending.catch(() => {});
    hold = undefined;
    const final = await second.logout();
    result = {
      concurrentMutationDenied: busy,
      state: final.state,
      lockReleased: !existsSync(paths.authLock),
      tokenRequests,
      rejectedEgress,
    };
  } else {
    throw new Error("Unknown private-auth engineering scenario");
  }

  privateOutput(result);
  console.log(`PRIVATE_AUTH_ENGINEERING_RESULT ${JSON.stringify({
    provenance: "engineering-owned-provider-fixture",
    providerInferenceExecuted: false,
    ...result,
  })}`);
} finally {
  hold?.resolve();
  const failures: unknown[] = [];
  for (const auth of services.reverse()) { try { await auth.close(); } catch (error) { failures.push(error); } }
  globalThis.fetch = originalFetch;
  server.stop(true);
  process.chdir(ROOT);
  for (const path of cleanup.reverse()) rmSync(path, { recursive: true, force: true });
  if (failures.length) throw new AggregateError(failures, "Engineering auth teardown failed");
}
