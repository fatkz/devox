import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { BrowserPipe, type CdpEvent } from "./browser-cdp";
import type { BrowserLimits, BrowserSnapshot } from "./browser-session";

function record(value: unknown): value is Record<string, unknown> { return !!value && typeof value === "object" && !Array.isArray(value); }
function object(value: unknown, label: string): Record<string, unknown> {
  if (!record(value)) throw new Error(`Malformed Chromium ${label}`);
  return value;
}
function string(value: unknown, label: string, maximum = 8192): string {
  if (typeof value !== "string" || value.length > maximum) throw new Error(`Invalid Chromium ${label}`);
  return value;
}
function http(value: string): boolean {
  try { const url = new URL(value); return ["http:", "https:"].includes(url.protocol) && !url.username && !url.password && !/[\x00-\x20\x7f]/.test(value); }
  catch { return false; }
}
const configuration: unknown = JSON.parse(process.argv[2] ?? "null");
if (!record(configuration)) throw new Error("Missing browser limits");
for (const key of ["requestTimeoutMs", "operationTimeoutMs", "maxRequestBytes", "maxResponseBytes", "maxDomChars", "maxEvaluationChars", "maxRequests", "maxMessageBytes"]) {
  if (!Number.isSafeInteger(configuration[key]) || Number(configuration[key]) <= 0 || Number(configuration[key]) > 16 * 1024 * 1024) throw new Error("Invalid browser limits");
}
// Every field above is checked once at the private fixed-entry IPC boundary.
const limits = configuration as unknown as BrowserLimits;
let pipe: BrowserPipe | undefined;
let privateDirectory: string | undefined;
let stopping = false;
let busy = false;
let input = Buffer.alloc(0);
let contextId = "";
let pageTargetId = "";
let pageSessionId = "";
let mainFrameId = "";
let pendingNavigation: { promise: Promise<void>; resolve(): void; reject(error: Error): void } | undefined;
const pageReady = Promise.withResolvers<void>();
const pageTargetReady = Promise.withResolvers<string>();
const sessions = new Map<string, { targetId: string; type: string }>();
const pendingHttp = new Map<string, { sessionId: string; fetchId: string; networkId?: string; resolve(value: Record<string, unknown>): void; reject(error: Error): void; timer: NodeJS.Timeout }>();
const cancelledHttp = new Set<string>();
const unsupported = new Set<string>();
let handling = 0;
let requestCount = 0;
const safeHeaders = /^(?:accept|accept-language|content-type|origin|referer|range|if-none-match|if-modified-since|sec-fetch-(?:dest|mode|site|user))$/i;

function send(message: object): void {
  const line = JSON.stringify(message) + "\n";
  if (Buffer.byteLength(line) > limits.maxMessageBytes) throw new Error("Browser worker output exceeds bound");
  process.stdout.write(line);
}
function unsupportedPath(reason: string): void {
  const bounded = reason.slice(0, 2048);
  if (unsupported.has(bounded)) return;
  if (unsupported.size >= 128) throw new Error("Browser unsupported-event bound exceeded");
  unsupported.add(bounded);
  send({ type: "unsupported", reason: bounded });
}
async function stop(error?: Error): Promise<void> {
  if (stopping) return;
  stopping = true;
  if (error) { send({ type: "fatal", message: error.message.slice(0, 4096) }); process.exitCode = 1; }
  pageReady.reject(error ?? new Error("Browser closed"));
  pageTargetReady.reject(error ?? new Error("Browser closed"));
  pendingNavigation?.reject(error ?? new Error("Browser closed"));
  for (const call of pendingHttp.values()) { clearTimeout(call.timer); call.reject(error ?? new Error("Browser closed")); }
  pendingHttp.clear();
  await pipe?.close();
  if (privateDirectory) rmSync(privateDirectory, { recursive: true, force: true });
  process.stdin.destroy();
}
function fail(error: unknown): void { void stop(error instanceof Error ? error : new Error(String(error))); }
function cdp(method: string, params: object = {}, sessionId?: string): Promise<Record<string, unknown>> {
  if (!pipe || stopping) return Promise.reject(new Error("Browser is closed"));
  return pipe.send(method, params, sessionId);
}

// Unsupported background/native transports are visibly rejected rather than
// converted into fabricated target responses. OS denial remains the authority;
// page shims only make the unsupported feature observable to the caller.
const restrictions = `(() => {
  const report = globalThis.__harnessUnsupported;
  const denied = name => function() { try { report(name); } catch {} throw new DOMException(name + ' is unsupported in contained evidence', 'NotSupportedError'); };
  for (const name of ['WebSocket','WebTransport','RTCPeerConnection','webkitRTCPeerConnection','Worker','SharedWorker','EventSource']) {
    try { Object.defineProperty(globalThis, name, { value: denied(name), writable: false, configurable: false }); } catch {}
  }
  try { Object.defineProperty(navigator, 'serviceWorker', { get: denied('ServiceWorker'), configurable: false }); } catch {}
  try { Object.defineProperty(navigator, 'credentials', { get: denied('Credentials'), configurable: false }); } catch {}
})();`;

async function attach(event: CdpEvent): Promise<void> {
  const sessionId = string(event.params.sessionId, "attached session", 256);
  const info = object(event.params.targetInfo, "target info");
  const targetId = string(info.targetId, "target ID", 256);
  const type = string(info.type, "target type", 64);
  const sameContext = info.browserContextId === contextId;
  // Auto-attach can arrive before createTarget's reply. Keep that target paused
  // until its exact host-created ID is known; never choose the first page seen.
  if (sameContext && type === "page" && !pageTargetId) await pageTargetReady.promise;
  const allowed = sameContext && (targetId === pageTargetId || type === "iframe");
  if (!allowed) {
    unsupportedPath(`Child target denied before execution: ${type}`);
    await cdp("Target.closeTarget", { targetId });
    return;
  }
  if (sessions.size >= 32) throw new Error("Browser child target bound exceeded");
  sessions.set(sessionId, { targetId, type });
  // Recursive auto-attach is installed before resuming any target. OOPIFs get
  // their own Fetch gate; workers/popups/background pages are never resumed.
  await cdp("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, sessionId);
  await cdp("Network.enable", { maxTotalBufferSize: 1024 * 1024, maxResourceBufferSize: 64 * 1024, maxPostDataSize: limits.maxRequestBytes }, sessionId);
  await cdp("Network.setCacheDisabled", { cacheDisabled: true }, sessionId);
  await cdp("Network.setBypassServiceWorker", { bypass: true }, sessionId);
  await cdp("Fetch.enable", { patterns: [{ urlPattern: "*", requestStage: "Request" }], handleAuthRequests: true }, sessionId);
  await cdp("Runtime.enable", {}, sessionId);
  await cdp("Runtime.addBinding", { name: "__harnessUnsupported" }, sessionId);
  await cdp("Page.enable", {}, sessionId);
  await cdp("Page.setInterceptFileChooserDialog", { enabled: true }, sessionId);
  await cdp("Page.addScriptToEvaluateOnNewDocument", { source: restrictions }, sessionId);
  await cdp("Runtime.runIfWaitingForDebugger", {}, sessionId);
  if (targetId === pageTargetId) { pageSessionId = sessionId; pageReady.resolve(); }
}

async function requestPaused(event: CdpEvent): Promise<void> {
  const sessionId = string(event.sessionId, "request session", 256);
  if (!sessions.has(sessionId)) throw new Error("Request from unattached browser target");
  const fetchId = string(event.params.requestId, "Fetch request ID", 256);
  const raw = object(event.params.request, "HTTP request");
  const url = string(raw.url, "request URL");
  const method = string(raw.method, "request method", 20);
  const resourceType = string(event.params.resourceType, "resource type", 64);
  if (!http(url)) {
    unsupportedPath(`Non-HTTP resource denied: ${url.split(":", 1)[0]}`);
    await cdp("Fetch.failRequest", { requestId: fetchId, errorReason: "BlockedByClient" }, sessionId);
    return;
  }
  if (!/^[A-Z]{1,20}$/.test(method)) throw new Error("Unsupported browser request method");
  if (++requestCount > limits.maxRequests || pendingHttp.size >= 16) throw new Error("Browser request count/concurrency bound exceeded");
  const headers: Record<string, string> = {};
  let headerBytes = 0;
  for (const [name, value] of Object.entries(object(raw.headers, "request headers"))) {
    if (!safeHeaders.test(name)) continue;
    const text = string(value, "header", 8192);
    if (/[\x00-\x1f\x7f]/.test(text)) throw new Error("Invalid browser request header");
    headerBytes += name.length + Buffer.byteLength(text);
    if (headerBytes > 8192) throw new Error("Browser request headers exceed bound");
    headers[name.toLowerCase()] = text;
  }
  let body = Buffer.alloc(0);
  if (Array.isArray(raw.postDataEntries) && raw.postDataEntries.length > 0 && raw.postDataEntries.every(entry => record(entry) && typeof entry.bytes === "string")) {
    const chunks: Buffer[] = [];
    let length = 0;
    for (const entry of raw.postDataEntries) {
      const encoded = string(object(entry, "body entry").bytes, "body entry bytes", Math.ceil(limits.maxRequestBytes / 3) * 4);
      if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) throw new Error("Invalid Chromium body encoding");
      const chunk = Buffer.from(encoded, "base64");
      length += chunk.length;
      if (length > limits.maxRequestBytes) throw new Error("Browser request body exceeds bound");
      chunks.push(chunk);
    }
    body = Buffer.concat(chunks);
  } else if (typeof raw.postData === "string" && /^(?:text\/|application\/(?:json|x-www-form-urlencoded|[a-z0-9.+-]+\+json))(?:;|$)/i.test(headers["content-type"] ?? "")) {
    body = Buffer.from(raw.postData, "utf8");
  } else if (raw.hasPostData === true || raw.postData !== undefined) {
    unsupportedPath("Request body is not losslessly available through CDP (binary/file/multipart bodies are unsupported)");
    await cdp("Fetch.failRequest", { requestId: fetchId, errorReason: "BlockedByClient" }, sessionId);
    return;
  }
  if (body.length > limits.maxRequestBytes) throw new Error("Browser request body exceeds bound");
  const requestId = randomUUID();
  const result = Promise.withResolvers<Record<string, unknown>>();
  const timer = setTimeout(() => fail(new Error("Browser authority response timed out")), limits.requestTimeoutMs + 1000);
  pendingHttp.set(requestId, { ...result, sessionId, fetchId, timer,
    networkId: typeof event.params.networkId === "string" ? event.params.networkId : undefined });
  send({ type: "http-request", request: { requestId, url, method, headers, bodyBase64: body.toString("base64"), resourceType,
    navigation: resourceType === "Document" } });
  handling++;
  try {
    const response = await result.promise;
    pendingHttp.delete(requestId); clearTimeout(timer);
    if (response.kind === "blocked") {
      await cdp("Fetch.failRequest", { requestId: fetchId, errorReason: "BlockedByClient" }, sessionId);
    } else if (response.kind === "response") {
      if (!Number.isSafeInteger(response.status) || Number(response.status) < 200 || Number(response.status) > 599 || !Array.isArray(response.headers) ||
        typeof response.bodyBase64 !== "string" || response.bodyBase64.length > Math.ceil(limits.maxResponseBytes / 3) * 4) throw new Error("Invalid host browser response");
      await cdp("Fetch.fulfillRequest", { requestId: fetchId, responseCode: response.status,
        responseHeaders: response.headers, body: response.bodyBase64 }, sessionId);
    } else throw new Error("Unknown host browser decision");
    send({ type: "http-settled", requestId });
  } catch (error) {
    if (!cancelledHttp.has(requestId)) throw error;
  } finally { pendingHttp.delete(requestId); clearTimeout(timer); handling--; }
}

function handleEvent(event: CdpEvent): void {
  if (stopping) return;
  if (event.method === "Target.attachedToTarget") { void attach(event).catch(fail); return; }
  if (event.method === "Fetch.requestPaused") { void requestPaused(event).catch(fail); return; }
  if (event.method === "Fetch.authRequired") {
    unsupportedPath("Browser HTTP authentication challenge requires host actor handling");
    void cdp("Fetch.continueWithAuth", { requestId: event.params.requestId, authChallengeResponse: { response: "CancelAuth" } }, event.sessionId).catch(fail);
    return;
  }
  if (event.method === "Runtime.bindingCalled" && event.params.name === "__harnessUnsupported") {
    unsupportedPath(`Page transport/API unsupported: ${string(event.params.payload, "unsupported API", 256)}`); return;
  }
  if (event.method === "Network.webSocketCreated" || event.method === "Network.webTransportCreated") {
    unsupportedPath(`Native background transport denied by OS: ${event.method}`); return;
  }
  if (event.method === "Page.fileChooserOpened" || event.method === "Browser.downloadWillBegin") {
    unsupportedPath("File selection/download is unsupported"); return;
  }
  if (event.method === "Target.detachedFromTarget" && typeof event.params.sessionId === "string") {
    if (event.params.sessionId === pageSessionId) { fail(new Error("Browser page target detached")); return; }
    sessions.delete(event.params.sessionId); return;
  }
  if (event.method === "Network.loadingFailed" && event.params.canceled === true) {
    for (const [requestId, call] of pendingHttp) {
      if (call.sessionId === event.sessionId && call.networkId === event.params.requestId) {
        cancelledHttp.add(requestId); clearTimeout(call.timer); pendingHttp.delete(requestId);
        call.reject(new Error("Browser request cancelled")); send({ type: "http-cancel", requestId });
      }
    }
    return;
  }
  if (event.method === "Network.requestWillBeSent") {
    const raw = object(event.params.request, "network request");
    const url = string(raw.url, "network URL");
    if (!http(url) && url !== "about:blank") unsupportedPath(`Non-HTTP navigation/resource is unsupported: ${url.split(":", 1)[0]}`);
    return;
  }
  if (event.method === "Page.frameNavigated") {
    const frame = object(event.params.frame, "frame navigation");
    if (event.sessionId === pageSessionId && !frame.parentId) {
      mainFrameId = string(frame.id, "frame ID", 256);
      const url = string(frame.url, "frame URL");
      if (url !== "about:blank" && !http(url)) {
        unsupportedPath("Non-HTTP top-level navigation denied");
        fail(new Error("Browser left the admitted HTTP(S) page; DOM/evaluation access denied"));
      }
    }
    return;
  }
  if (event.method === "Page.domContentEventFired" && event.sessionId === pageSessionId) pendingNavigation?.resolve();
  if (event.method === "Page.javascriptDialogOpening") {
    unsupportedPath("Page JavaScript dialog dismissed; interactive dialogs are unsupported");
    void cdp("Page.handleJavaScriptDialog", { accept: false }, event.sessionId).catch(fail);
  }
}

async function idle(): Promise<void> {
  const deadline = Date.now() + limits.operationTimeoutMs;
  let quiet = 0;
  while (quiet < 2) {
    if (stopping) throw new Error("Browser closed");
    if (Date.now() > deadline) throw new Error("Browser traffic did not become idle within operation bound");
    await Bun.sleep(25);
    quiet = pendingHttp.size === 0 && handling === 0 ? quiet + 1 : 0;
  }
}
async function admittedPage(): Promise<void> {
  const tree = object((await cdp("Page.getFrameTree", {}, pageSessionId)).frameTree, "frame tree");
  const frame = object(tree.frame, "main frame");
  mainFrameId = string(frame.id, "main frame ID", 256);
  if (!http(string(frame.url, "main frame URL"))) throw new Error("DOM/evaluation requires an admitted HTTP(S) navigation");
}
function evaluated(reply: Record<string, unknown>): unknown {
  if (reply.exceptionDetails) {
    const detail = object(reply.exceptionDetails, "page exception");
    throw new Error(`Page JavaScript failed: ${string(detail.text, "exception text", 1024)}`);
  }
  const value = object(reply.result, "page evaluation");
  const json = string(value.value, "serialized page result", Math.max(limits.maxEvaluationChars, limits.maxDomChars) * 8 + 16_384);
  return JSON.parse(json);
}
async function snapshot(): Promise<BrowserSnapshot> {
  await admittedPage();
  const world = await cdp("Page.createIsolatedWorld", { frameId: mainFrameId, worldName: "harness-readable-dom", grantUniveralAccess: false }, pageSessionId);
  if (!Number.isSafeInteger(world.executionContextId)) throw new Error("No isolated DOM context");
  const expression = `(() => {
    const max = ${limits.maxDomChars}; let remaining = max, dom = '', text = '', truncated = false, nodes = 0;
    const add = (value, target) => { const piece = value.slice(0, remaining); remaining -= piece.length; if (piece.length < value.length) truncated = true; if (target === 'dom') dom += piece; else text += piece; };
    const escape = value => value.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
    const visit = node => {
      if (++nodes > 2000 || remaining <= 0) { truncated = true; return; }
      if (node.nodeType === 3) { const value = node.nodeValue ?? ''; add(escape(value), 'dom'); add(value + '\\n', 'text'); return; }
      if (node.nodeType !== 1) return;
      const name = node.localName;
      if (['script','style','noscript','template'].includes(name)) return;
      add('<' + name, 'dom');
      for (const key of ['id','class','href','src','name','type','role','aria-label','alt']) { const value = node.getAttribute(key); if (value !== null) add(' ' + key + '="' + escape(value.slice(0,512)) + '"', 'dom'); }
      add('>', 'dom');
      for (let child = node.firstChild; child; child = child.nextSibling) { if (remaining <= 0 || nodes >= 2000) { truncated = true; break; } visit(child); }
      add('</' + name + '>', 'dom');
    };
    if (document.documentElement) visit(document.documentElement);
    return JSON.stringify({url: location.href, title: document.title.slice(0,1024), text, dom, truncated});
  })()`;
  const result = evaluated(await cdp("Runtime.evaluate", { expression, contextId: world.executionContextId,
    returnByValue: true, timeout: Math.min(5000, limits.operationTimeoutMs) }, pageSessionId));
  if (!record(result) || typeof result.url !== "string" || typeof result.title !== "string" || typeof result.dom !== "string" ||
    typeof result.text !== "string" || typeof result.truncated !== "boolean" || result.dom.length + result.text.length > limits.maxDomChars) throw new Error("Invalid bounded DOM snapshot");
  return { url: result.url, title: result.title, dom: result.dom, text: result.text, truncated: result.truncated };
}
async function operation(message: Record<string, unknown>): Promise<void> {
  const id = string(message.id, "operation ID", 256);
  if (busy) throw new Error("Concurrent browser operations are unsupported");
  busy = true;
  try {
    let value: unknown;
    if (message.type === "navigate") {
      const url = string(message.url, "navigation URL");
      if (!http(url)) throw new Error("Navigation requires credential-free HTTP(S)");
      pendingNavigation = Promise.withResolvers<void>();
      // Install rejection observation before Page.navigate; failure events can
      // arrive while the navigate CDP reply is still in flight.
      const loaded = pendingNavigation.promise;
      void loaded.catch(() => {});
      const response = await cdp("Page.navigate", { url }, pageSessionId);
      if (typeof response.errorText === "string") throw new Error(`Navigation failed: ${response.errorText.slice(0, 1024)}`);
      if (response.loaderId !== undefined) await loaded;
      await idle();
      value = await snapshot();
    } else if (message.type === "snapshot") {
      await idle(); value = await snapshot();
    } else if (message.type === "evaluate") {
      await admittedPage();
      const source = string(message.source, "evaluation source", limits.maxEvaluationChars);
      if (Buffer.byteLength(source) > limits.maxEvaluationChars) throw new Error("Evaluation source exceeds bound");
      const expression = `(async () => { const value = await (0,eval)(${JSON.stringify(source)}); const json = JSON.stringify(value === undefined ? null : value); if (typeof json !== 'string' || json.length > ${limits.maxEvaluationChars}) throw new Error('Evaluation result exceeds bound'); return json; })()`;
      value = evaluated(await cdp("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true,
        timeout: Math.min(5000, limits.operationTimeoutMs) }, pageSessionId));
      await idle(); await admittedPage();
    } else throw new Error("Unknown browser operation");
    send({ type: "result", id, value });
  } catch (error) {
    if (!stopping) send({ type: "error", id, message: error instanceof Error ? error.message.slice(0, 2048) : "Browser operation failed" });
  } finally { pendingNavigation = undefined; busy = false; }
}

async function start(): Promise<void> {
  // Fail closed even if this fixed entry point is invoked without its host API.
  // This is a sanity check in addition to the host-owned bwrap capability, not
  // a claim that environment strings alone establish isolation.
  if (process.platform !== "linux" || process.env.HOME !== "/tmp/home" || process.env.TMPDIR !== "/tmp") throw new Error("Browser worker requires the admitted Linux isolation environment");
  const status = readFileSync("/proc/self/status", "utf8");
  const uidMap = readFileSync("/proc/self/uid_map", "utf8").trim().replace(/\s+/g, " ");
  if (!/^Seccomp:\s+2$/m.test(status) || !/^NoNewPrivs:\s+1$/m.test(status) || uidMap === "0 0 4294967295") throw new Error("Chromium --no-sandbox requires outer user namespaces and seccomp");
  privateDirectory = mkdtempSync("/tmp/harness-browser-");
  const profile = join(privateDirectory, "profile"), home = join(privateDirectory, "home"), temp = join(privateDirectory, "temp"), runtime = join(privateDirectory, "runtime");
  for (const directory of [profile, home, temp, runtime]) mkdirSync(directory, { mode: 0o700 });
  // The dedicated packaged engine has no Chrome ProcessSingleton host socket.
  // Full Chrome's profile service is not granted arbitrary Unix socket creation.
  pipe = new BrowserPipe("/usr/lib/chromium/chromium-headless-shell", profile, home, temp, runtime, limits.operationTimeoutMs, limits.maxMessageBytes);
  pipe.onFailure = error => { if (!stopping) fail(error); };
  pipe.onEvent = event => { try { handleEvent(event); } catch (error) { fail(error); } };
  const version = await cdp("Browser.getVersion");
  // Inventory and close only the fresh engine's existing blank pages before
  // auto-attach. A later unexpected page is not silently treated as bootstrap.
  const initialTargets = (await cdp("Target.getTargets")).targetInfos;
  if (!Array.isArray(initialTargets) || initialTargets.length > 32) throw new Error("Invalid browser bootstrap target inventory");
  for (const raw of initialTargets) {
    const target = object(raw, "bootstrap target");
    if (target.type === "browser") continue;
    if (target.type !== "page" || target.url !== "" && target.url !== "about:blank") throw new Error("Unexpected nonblank browser bootstrap target");
    await cdp("Target.closeTarget", { targetId: string(target.targetId, "bootstrap target ID", 256) });
  }
  const context = await cdp("Target.createBrowserContext", { disposeOnDetach: true });
  contextId = string(context.browserContextId, "browser context", 256);
  await cdp("Browser.setDownloadBehavior", { behavior: "deny", browserContextId: contextId, eventsEnabled: true });
  await cdp("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
  const page = await cdp("Target.createTarget", { url: "about:blank", browserContextId: contextId });
  if (pageTargetId && pageTargetId !== page.targetId) throw new Error("Unexpected browser startup target");
  pageTargetId = string(page.targetId, "startup target", 256);
  pageTargetReady.resolve(pageTargetId);
  await pageReady.promise;
  send({ type: "ready", protocol: 1, browserVersion: string(version.product, "browser version", 256) });
  process.stdin.on("data", (chunk: Buffer) => {
    if (stopping) return;
    try {
      input = Buffer.concat([input, chunk]);
      let end: number;
      while ((end = input.indexOf(10)) >= 0) {
        if (end > limits.maxMessageBytes) throw new Error("Browser worker input exceeds bound");
        const message = object(JSON.parse(input.subarray(0, end).toString("utf8")), "host IPC");
        input = input.subarray(end + 1);
        if (message.type === "http-response") {
          const requestId = string(message.requestId, "host request ID", 256);
          const call = pendingHttp.get(requestId);
          if (!call) { if (cancelledHttp.has(requestId)) continue; throw new Error("Unknown host HTTP response"); }
          call.resolve(message);
        } else if (["navigate", "snapshot", "evaluate"].includes(String(message.type))) void operation(message).catch(fail);
        else throw new Error("Unknown browser worker command");
      }
      if (input.length > limits.maxMessageBytes) throw new Error("Browser worker input exceeds bound");
    } catch (error) { fail(error); }
  });
  process.stdin.once("end", () => { void stop(); });
  process.stdin.once("error", fail);
}
void pageTargetReady.promise.catch(() => {});
// Attach a handler immediately: startup may fail before the page-ready wait.
void pageReady.promise.catch(() => {});
void start().catch(fail);
